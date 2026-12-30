use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::json_wire::{as_bool_or, as_opt_i64, as_str, JsonVal};
use crate::sha256::{constant_time_eq_ascii, domain_sha256_hex, sha256_hex};

pub const DOMAIN_SOURCE_BLOB: u8 = 0x10;
pub const DOMAIN_PATCH_HUNK: u8 = 0x11;
pub const DOMAIN_TOOLCHAIN_SPEC: u8 = 0x12;
pub const DOMAIN_BUILD_ARTIFACT: u8 = 0x13;
const INF_CAP: i64 = 1_000_000_000;

fn kind_prefix(kind: &str) -> Result<Option<u8>, String> {
    match kind {
        "source" => Ok(Some(DOMAIN_SOURCE_BLOB)),
        "patch_hunk" => Ok(Some(DOMAIN_PATCH_HUNK)),
        "toolchain" => Ok(Some(DOMAIN_TOOLCHAIN_SPEC)),
        "artifact" => Ok(Some(DOMAIN_BUILD_ARTIFACT)),
        "ambient" => Ok(None),
        other => Err(format!("unknown provenance node kind: {other}")),
    }
}

pub fn canonicalize_text_lf(text: &str) -> Vec<u8> {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\r' {
            if chars.peek() == Some(&'\n') {
                let _ = chars.next();
            }
            out.push('\n');
        } else {
            out.push(ch);
        }
    }
    out.into_bytes()
}

fn decode_hex_bytes(hex: &str) -> Result<Vec<u8>, String> {
    let clean = hex.trim();
    if clean.len() % 2 != 0 {
        return Err("hex string must have even length".to_string());
    }
    (0..clean.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).map_err(|_| "invalid hex byte".into()))
        .collect()
}

struct NodeEvalResult {
    attested_map: BTreeMap<String, bool>,
    artifact_ids: BTreeSet<String>,
    node_digests: BTreeMap<String, JsonVal>,
    mismatches: Vec<JsonVal>,
}

fn evaluate_nodes(obj: &BTreeMap<String, JsonVal>) -> Result<NodeEvalResult, String> {
    let Some(JsonVal::Arr(arr)) = obj.get("nodes") else {
        return Err("missing nodes array".to_string());
    };
    let mut by_id: BTreeMap<String, &BTreeMap<String, JsonVal>> = BTreeMap::new();
    for item in arr {
        let JsonVal::Obj(m) = item else {
            return Err("node entry must be object".to_string());
        };
        let id = as_str(m, "id").to_string();
        if id.is_empty() {
            return Err("node id must be non-empty".to_string());
        }
        by_id.insert(id, m);
    }
    let mut res = NodeEvalResult {
        attested_map: BTreeMap::new(),
        artifact_ids: BTreeSet::new(),
        node_digests: BTreeMap::new(),
        mismatches: Vec::new(),
    };
    for (id, m) in by_id {
        eval_single_node(&id, m, &mut res)?;
    }
    Ok(res)
}

fn eval_single_node(
    id: &str,
    m: &BTreeMap<String, JsonVal>,
    res: &mut NodeEvalResult,
) -> Result<(), String> {
    let kind = as_str(m, "kind");
    if kind == "artifact" {
        res.artifact_ids.insert(id.to_string());
    }
    let Some(req_prefix) = kind_prefix(kind)? else {
        res.attested_map.insert(id.to_string(), false);
        return Ok(());
    };
    if let Some(exp_pref) = as_opt_i64(m, "domain_prefix") {
        if exp_pref != i64::from(req_prefix) {
            res.mismatches.push(make_mismatch(
                id,
                m.get("expected_sha256"),
                None,
                "DOMAIN_PREFIX_MISMATCH",
            ));
            res.attested_map.insert(id.to_string(), false);
            return Ok(());
        }
    }
    let has_content = matches!(m.get("content"), Some(JsonVal::Str(_)))
        || matches!(m.get("content_hex"), Some(JsonVal::Str(_)));
    if !has_content {
        res.attested_map
            .insert(id.to_string(), as_bool_or(m, "attested", false));
        return Ok(());
    }
    let payload = extract_node_payload(m)?;
    let computed = domain_sha256_hex(req_prefix, &payload);
    res.node_digests
        .insert(id.to_string(), JsonVal::Str(computed.clone()));
    if let Some(JsonVal::Str(expected)) = m.get("expected_sha256") {
        if !constant_time_eq_ascii(&computed, expected) {
            res.mismatches.push(make_mismatch(
                id,
                Some(&JsonVal::Str(expected.clone())),
                Some(&computed),
                "SHA256_DIGEST_MISMATCH",
            ));
            res.attested_map.insert(id.to_string(), false);
            return Ok(());
        }
    }
    res.attested_map
        .insert(id.to_string(), as_bool_or(m, "attested", true));
    Ok(())
}

fn extract_node_payload(m: &BTreeMap<String, JsonVal>) -> Result<Vec<u8>, String> {
    let is_binary = as_bool_or(m, "is_binary", false);
    if let Some(JsonVal::Str(hex)) = m.get("content_hex") {
        return decode_hex_bytes(hex);
    }
    let text = as_str(m, "content");
    if is_binary {
        Ok(text.as_bytes().to_vec())
    } else {
        Ok(canonicalize_text_lf(text))
    }
}

fn make_mismatch(
    node_id: &str,
    expected: Option<&JsonVal>,
    computed: Option<&str>,
    reason: &str,
) -> JsonVal {
    let mut mm = BTreeMap::new();
    mm.insert(
        "computed_sha256".into(),
        computed.map_or(JsonVal::Null, |c| JsonVal::Str(c.to_string())),
    );
    mm.insert(
        "expected_sha256".into(),
        match expected {
            Some(JsonVal::Str(s)) => JsonVal::Str(s.clone()),
            _ => JsonVal::Null,
        },
    );
    mm.insert("node_id".into(), JsonVal::Str(node_id.to_string()));
    mm.insert("reason".into(), JsonVal::Str(reason.to_string()));
    JsonVal::Obj(mm)
}

fn resolve_run_digest(dr: &BTreeMap<String, JsonVal>, slot: &str) -> Result<String, String> {
    let hex_key = format!("{slot}_hex");
    let content_key = format!("{slot}_content");
    let sha_key = format!("{slot}_sha256");
    if let Some(JsonVal::Str(h)) = dr.get(&hex_key) {
        return Ok(domain_sha256_hex(DOMAIN_BUILD_ARTIFACT, &decode_hex_bytes(h)?));
    }
    if let Some(JsonVal::Str(c)) = dr.get(&content_key) {
        return Ok(domain_sha256_hex(DOMAIN_BUILD_ARTIFACT, c.as_bytes()));
    }
    if let Some(JsonVal::Str(s)) = dr.get(&sha_key) {
        return Ok(s.to_ascii_lowercase());
    }
    Ok(String::new())
}

fn check_double_run(obj: &BTreeMap<String, JsonVal>) -> Result<(bool, String, String), String> {
    let Some(JsonVal::Obj(dr)) = obj.get("double_run") else {
        return Ok((false, String::new(), String::new()));
    };
    let d1 = resolve_run_digest(dr, "run1")?;
    let d2 = resolve_run_digest(dr, "run2")?;
    let eq = !d1.is_empty() && !d2.is_empty() && constant_time_eq_ascii(&d1, &d2);
    Ok((eq, d1, d2))
}

#[derive(Clone)]
struct FlowEdge {
    to: usize,
    rev: usize,
    cap: i64,
}

struct Dinic {
    adj: Vec<Vec<FlowEdge>>,
    level: Vec<i32>,
    ptr: Vec<usize>,
}

impl Dinic {
    fn new(n: usize) -> Self {
        Self {
            adj: vec![Vec::new(); n],
            level: vec![-1; n],
            ptr: vec![0; n],
        }
    }

    fn add_edge(&mut self, u: usize, v: usize, cap: i64) {
        let u_rev = self.adj[v].len();
        let v_rev = self.adj[u].len();
        self.adj[u].push(FlowEdge { to: v, rev: u_rev, cap });
        self.adj[v].push(FlowEdge { to: u, rev: v_rev, cap: 0 });
    }

    fn bfs(&mut self, s: usize, t: usize) -> bool {
        self.level.fill(-1);
        self.level[s] = 0;
        let mut q = VecDeque::new();
        q.push_back(s);
        while let Some(u) = q.pop_front() {
            for e in &self.adj[u] {
                if e.cap > 0 && self.level[e.to] < 0 {
                    self.level[e.to] = self.level[u] + 1;
                    q.push_back(e.to);
                }
            }
        }
        self.level[t] >= 0
    }

    fn dfs(&mut self, u: usize, t: usize, pushed: i64) -> i64 {
        if pushed == 0 || u == t {
            return pushed;
        }
        while self.ptr[u] < self.adj[u].len() {
            let idx = self.ptr[u];
            let to = self.adj[u][idx].to;
            let cap = self.adj[u][idx].cap;
            let rev = self.adj[u][idx].rev;
            if self.level[u] + 1 == self.level[to] && cap > 0 {
                let tr = self.dfs(to, t, pushed.min(cap));
                if tr > 0 {
                    self.adj[u][idx].cap -= tr;
                    self.adj[to][rev].cap += tr;
                    return tr;
                }
            }
            self.ptr[u] += 1;
        }
        0
    }

    fn max_flow(&mut self, s: usize, t: usize) -> i64 {
        let mut flow = 0;
        while self.bfs(s, t) {
            self.ptr.fill(0);
            loop {
                let pushed = self.dfs(s, t, INF_CAP);
                if pushed == 0 {
                    break;
                }
                flow += pushed;
            }
        }
        flow
    }
}

fn parse_sorted_edges(
    obj: &BTreeMap<String, JsonVal>,
    all_nodes: &mut BTreeSet<String>,
) -> Result<Vec<(String, String, i64)>, String> {
    let mut map: BTreeMap<(String, String), i64> = BTreeMap::new();
    if let Some(JsonVal::Arr(arr)) = obj.get("edges") {
        for item in arr {
            let JsonVal::Obj(m) = item else {
                return Err("edge entry must be object".to_string());
            };
            let src = as_str(m, "src").to_string();
            let dst = as_str(m, "dst").to_string();
            let cap = as_opt_i64(m, "capacity").unwrap_or(1);
            if src.is_empty() || dst.is_empty() || cap <= 0 {
                return Err("edge requires non-empty src/dst and positive capacity".to_string());
            }
            all_nodes.insert(src.clone());
            all_nodes.insert(dst.clone());
            *map.entry((src, dst)).or_insert(0) += cap;
        }
    }
    Ok(map.into_iter().map(|((u, v), c)| (u, v, c)).collect())
}

fn run_flow_with_active(
    node_ids: &[String],
    unattested: &BTreeSet<String>,
    targets: &BTreeSet<String>,
    edges: &[(String, String, i64)],
    removed: &[bool],
) -> i64 {
    let n = node_ids.len();
    let idx_map: BTreeMap<&str, usize> = node_ids
        .iter()
        .enumerate()
        .map(|(i, s)| (s.as_str(), i))
        .collect();
    let src_super = n;
    let snk_super = n + 1;
    let mut dinic = Dinic::new(n + 2);
    for u in unattested {
        if !targets.contains(u) {
            if let Some(&ui) = idx_map.get(u.as_str()) {
                dinic.add_edge(src_super, ui, INF_CAP);
            }
        }
    }
    for t in targets {
        if !unattested.contains(t) {
            if let Some(&ti) = idx_map.get(t.as_str()) {
                dinic.add_edge(ti, snk_super, INF_CAP);
            }
        }
    }
    for (i, (u, v, cap)) in edges.iter().enumerate() {
        if !removed[i] {
            dinic.add_edge(idx_map[u.as_str()], idx_map[v.as_str()], *cap);
        }
    }
    dinic.max_flow(src_super, snk_super)
}

fn compute_lexicographic_mincut(
    node_ids: &[String],
    unattested: &BTreeSet<String>,
    targets: &BTreeSet<String>,
    edges: &[(String, String, i64)],
) -> (i64, Vec<JsonVal>) {
    let mut removed = vec![false; edges.len()];
    let initial_flow = run_flow_with_active(node_ids, unattested, targets, edges, &removed);
    let mut cur_flow = initial_flow;
    let mut cut_edges = Vec::new();
    for i in 0..edges.len() {
        if cur_flow == 0 {
            break;
        }
        removed[i] = true;
        let next_flow = run_flow_with_active(node_ids, unattested, targets, edges, &removed);
        if cur_flow - next_flow == edges[i].2 {
            cur_flow = next_flow;
            let mut em = BTreeMap::new();
            em.insert("capacity".into(), JsonVal::Num(edges[i].2));
            em.insert("dst".into(), JsonVal::Str(edges[i].1.clone()));
            em.insert("src".into(), JsonVal::Str(edges[i].0.clone()));
            cut_edges.push(JsonVal::Obj(em));
        } else {
            removed[i] = false;
        }
    }
    (initial_flow, cut_edges)
}

fn parse_targets(
    obj: &BTreeMap<String, JsonVal>,
    default_artifacts: &BTreeSet<String>,
) -> Result<BTreeSet<String>, String> {
    let Some(JsonVal::Arr(arr)) = obj.get("target_artifacts") else {
        return Ok(default_artifacts.clone());
    };
    if arr.is_empty() {
        return Ok(default_artifacts.clone());
    }
    let mut out = BTreeSet::new();
    for item in arr {
        let JsonVal::Str(s) = item else {
            return Err("target_artifacts entry must be string".to_string());
        };
        out.insert(s.clone());
    }
    Ok(out)
}

pub fn handle_verify_patch_cut(obj: &BTreeMap<String, JsonVal>) -> Result<JsonVal, String> {
    let node_res = evaluate_nodes(obj)?;
    let targets = parse_targets(obj, &node_res.artifact_ids)?;
    let mut all_nodes: BTreeSet<String> = node_res.attested_map.keys().cloned().collect();
    for t in &targets {
        all_nodes.insert(t.clone());
    }
    let edges = parse_sorted_edges(obj, &mut all_nodes)?;
    let unattested: BTreeSet<String> = all_nodes
        .iter()
        .filter(|n| !node_res.attested_map.get(*n).copied().unwrap_or(false))
        .cloned()
        .collect();
    let direct_tainted: Vec<JsonVal> = targets
        .intersection(&unattested)
        .cloned()
        .map(JsonVal::Str)
        .collect();
    let node_vec: Vec<String> = all_nodes.into_iter().collect();
    let (mincut_cap, cut_edges) = compute_lexicographic_mincut(&node_vec, &unattested, &targets, &edges);
    let (dr_eq, d1, d2) = check_double_run(obj)?;
    Ok(build_provenance_response(
        node_res,
        &targets,
        &unattested,
        direct_tainted,
        mincut_cap,
        cut_edges,
        (dr_eq, d1, d2),
    ))
}

fn build_provenance_response(
    node_res: NodeEvalResult,
    targets: &BTreeSet<String>,
    unattested: &BTreeSet<String>,
    direct_tainted: Vec<JsonVal>,
    mincut_cap: i64,
    cut_edges: Vec<JsonVal>,
    dr: (bool, String, String),
) -> JsonVal {
    let (dr_eq, d1, d2) = dr;
    let is_white = !targets.is_empty()
        && node_res.mismatches.is_empty()
        && direct_tainted.is_empty()
        && dr_eq
        && mincut_cap == 0;
    let verdict = if is_white { "WHITE" } else { "BLACK" };
    let div_pair = if dr_eq {
        JsonVal::Null
    } else {
        JsonVal::Arr(vec![JsonVal::Str(d1.clone()), JsonVal::Str(d2.clone())])
    };
    let mut out = BTreeMap::new();
    out.insert("digest_mismatches".into(), JsonVal::Arr(node_res.mismatches));
    out.insert("direct_tainted_targets".into(), JsonVal::Arr(direct_tainted));
    out.insert("divergent_digest_pair".into(), div_pair);
    out.insert("double_run_equal".into(), JsonVal::Bool(dr_eq));
    out.insert("double_run_sha256".into(), JsonVal::Arr(vec![JsonVal::Str(d1), JsonVal::Str(d2)]));
    out.insert("min_unattested_cut_edges".into(), JsonVal::Arr(cut_edges));
    out.insert("node_digests".into(), JsonVal::Obj(node_res.node_digests));
    out.insert("ok".into(), JsonVal::Bool(true));
    out.insert(
        "target_artifacts".into(),
        JsonVal::Arr(targets.iter().cloned().map(JsonVal::Str).collect()),
    );
    out.insert("unattested_mincut_capacity".into(), JsonVal::Num(mincut_cap));
    out.insert(
        "unattested_nodes".into(),
        JsonVal::Arr(unattested.iter().cloned().map(JsonVal::Str).collect()),
    );
    out.insert("verdict".into(), JsonVal::Str(verdict.to_string()));
    let receipt = sha256_hex(JsonVal::Obj(out.clone()).to_canonical_json().as_bytes());
    out.insert("receipt_sha256".into(), JsonVal::Str(receipt));
    JsonVal::Obj(out)
}
