use std::collections::BTreeMap;

use crate::json_wire::{as_opt_i64, as_str, JsonVal};
use crate::sha256::sha256_hex;

pub const DEFAULT_MAX_PAKSA_PREDS: usize = 2048;

struct TraceRow {
    id: String,
    bits: Vec<u8>,
    words: Vec<u64>,
}

struct CorpusMatrix {
    predicates: Vec<String>,
    instrumented: Vec<bool>,
    paksa: TraceRow,
    vipaksa: Vec<TraceRow>,
    sap_pred_words: Vec<Vec<u64>>,
    vip_pred_words: Vec<Vec<u64>>,
}

fn pack_pred_bits(bits: &[u8]) -> Vec<u64> {
    let n_words = bits.len().div_ceil(64);
    let mut words = vec![0u64; n_words];
    for (idx, &b) in bits.iter().enumerate() {
        if b != 0 {
            words[idx / 64] |= 1u64 << (idx % 64);
        }
    }
    words
}

fn parse_trace_row(val: &JsonVal, n_preds: usize) -> Result<TraceRow, String> {
    let JsonVal::Obj(m) = val else {
        return Err("trace entry must be object".to_string());
    };
    let id = as_str(m, "id").to_string();
    if id.is_empty() {
        return Err("trace id must be non-empty".to_string());
    }
    let Some(JsonVal::Arr(arr)) = m.get("bits") else {
        return Err("trace missing bits array".to_string());
    };
    if arr.len() != n_preds {
        return Err("trace bits length mismatch with predicates".to_string());
    }
    let mut bits = Vec::with_capacity(n_preds);
    for item in arr {
        let bit = match item {
            JsonVal::Num(0) | JsonVal::Bool(false) => 0u8,
            JsonVal::Num(1) | JsonVal::Bool(true) => 1u8,
            _ => return Err("trace bit must be 0 or 1".to_string()),
        };
        bits.push(bit);
    }
    let words = pack_pred_bits(&bits);
    Ok(TraceRow { id, bits, words })
}

fn parse_trace_list(
    obj: &BTreeMap<String, JsonVal>,
    key: &str,
    n_preds: usize,
) -> Result<Vec<TraceRow>, String> {
    let Some(JsonVal::Arr(arr)) = obj.get(key) else {
        return Ok(Vec::new());
    };
    arr.iter().map(|v| parse_trace_row(v, n_preds)).collect()
}

fn transpose_trace_words(traces: &[TraceRow], n_preds: usize) -> Vec<Vec<u64>> {
    let n_words = traces.len().div_ceil(64);
    let mut matrix = vec![vec![0u64; n_words]; n_preds];
    for (t_idx, tr) in traces.iter().enumerate() {
        let w = t_idx / 64;
        let mask = 1u64 << (t_idx % 64);
        for (p_idx, &b) in tr.bits.iter().enumerate() {
            if b != 0 {
                matrix[p_idx][w] |= mask;
            }
        }
    }
    matrix
}

fn parse_corpus(obj: &BTreeMap<String, JsonVal>) -> Result<CorpusMatrix, String> {
    let Some(JsonVal::Arr(p_arr)) = obj.get("predicates") else {
        return Err("missing predicates array".to_string());
    };
    if p_arr.is_empty() {
        return Err("predicates array must be non-empty".to_string());
    }
    let mut predicates = Vec::with_capacity(p_arr.len());
    for item in p_arr {
        let JsonVal::Str(s) = item else {
            return Err("predicate name must be string".to_string());
        };
        predicates.push(s.clone());
    }
    let n_preds = predicates.len();
    let instrumented = parse_instrumented(obj, n_preds)?;
    let Some(paksa_val) = obj.get("paksa_trace") else {
        return Err("missing paksa_trace".to_string());
    };
    let paksa = parse_trace_row(paksa_val, n_preds)?;
    let sapaksa = parse_trace_list(obj, "sapaksa_traces", n_preds)?;
    let vipaksa = parse_trace_list(obj, "vipaksa_traces", n_preds)?;
    if vipaksa.is_empty() {
        return Err("vipaksa_traces must contain at least 1 passing trace".to_string());
    }
    let sap_pred_words = transpose_trace_words(&sapaksa, n_preds);
    let vip_pred_words = transpose_trace_words(&vipaksa, n_preds);
    Ok(CorpusMatrix {
        predicates,
        instrumented,
        paksa,
        vipaksa,
        sap_pred_words,
        vip_pred_words,
    })
}

fn parse_instrumented(obj: &BTreeMap<String, JsonVal>, n_preds: usize) -> Result<Vec<bool>, String> {
    let Some(JsonVal::Arr(arr)) = obj.get("instrumented") else {
        return Ok(vec![true; n_preds]);
    };
    if arr.len() != n_preds {
        return Err("instrumented length mismatch with predicates".to_string());
    }
    arr.iter()
        .map(|v| match v {
            JsonVal::Num(0) | JsonVal::Bool(false) => Ok(false),
            JsonVal::Num(1) | JsonVal::Bool(true) => Ok(true),
            _ => Err("instrumented flag must be 0/1 or bool".to_string()),
        })
        .collect()
}

fn popcount_words(words: &[u64]) -> usize {
    words.iter().map(|w| w.count_ones() as usize).sum()
}

fn hamming_words(a: &[u64], b: &[u64]) -> usize {
    a.iter().zip(b.iter()).map(|(x, y)| (x ^ y).count_ones() as usize).sum()
}

fn nearest_vipaksa_witness(
    paksa_words: &[u64],
    vipaksa: &[TraceRow],
    hit_words: &[u64],
) -> Option<(String, usize)> {
    let mut best: Option<(usize, String, usize)> = None;
    for (j, tr) in vipaksa.iter().enumerate() {
        let hit = (hit_words[j / 64] >> (j % 64)) & 1;
        if hit == 0 {
            continue;
        }
        let dist = hamming_words(paksa_words, &tr.words);
        let cand = (dist, tr.id.clone(), j);
        if best.as_ref().is_none_or(|cur| cand < *cur) {
            best = Some(cand);
        }
    }
    best.map(|(d, id, _)| (id, d))
}

struct SignStats {
    label: String,
    instrumented: bool,
    paksa_hit: u8,
    sap_words: Vec<u64>,
    vip_words: Vec<u64>,
}

fn evaluate_sign_obj(corpus: &CorpusMatrix, stats: &SignStats) -> BTreeMap<String, JsonVal> {
    let sap_hits = popcount_words(&stats.sap_words);
    let vip_hits = popcount_words(&stats.vip_words);
    let (verdict, hetvabhasa, alibi, witness) = classify_sign(
        corpus,
        stats.instrumented,
        stats.paksa_hit,
        sap_hits,
        vip_hits,
        &stats.vip_words,
    );
    let mut m = BTreeMap::new();
    m.insert("anupalabdhi_alibi".into(), JsonVal::Bool(alibi));
    match witness {
        Some((id, dist)) => {
            m.insert("counterexample_trace".into(), JsonVal::Str(id));
            m.insert("hamming_distance".into(), JsonVal::Num(dist as i64));
        }
        None => {
            m.insert("counterexample_trace".into(), JsonVal::Null);
            m.insert("hamming_distance".into(), JsonVal::Null);
        }
    }
    m.insert(
        "hetvabhasa".into(),
        hetvabhasa.map_or(JsonVal::Null, |h| JsonVal::Str(h.to_string())),
    );
    m.insert("instrumented".into(), JsonVal::Bool(stats.instrumented));
    m.insert("paksa_hit".into(), JsonVal::Num(stats.paksa_hit as i64));
    m.insert("predicate".into(), JsonVal::Str(stats.label.clone()));
    m.insert("sapaksa_hits".into(), JsonVal::Num(sap_hits as i64));
    m.insert("verdict".into(), JsonVal::Str(verdict.to_string()));
    m.insert("vipaksa_hits".into(), JsonVal::Num(vip_hits as i64));
    m
}

fn classify_sign<'a>(
    corpus: &CorpusMatrix,
    instrumented: bool,
    paksa_hit: u8,
    sap_hits: usize,
    vip_hits: usize,
    vip_words: &[u64],
) -> (&'a str, Option<&'a str>, bool, Option<(String, usize)>) {
    if !instrumented {
        return ("BLACK", Some("ASIDDHA"), false, None);
    }
    if paksa_hit == 0 {
        return ("BLACK", Some("ASIDDHA"), true, None);
    }
    if vip_hits > 0 {
        let w = nearest_vipaksa_witness(&corpus.paksa.words, &corpus.vipaksa, vip_words);
        let fallacy = if sap_hits >= 1 {
            "SADHARANA_ANAIKANTIKA"
        } else {
            "VIRUDDHA"
        };
        return ("BLACK", Some(fallacy), false, w);
    }
    if sap_hits == 0 {
        return ("BLACK", Some("ASADHARANA_ANAIKANTIKA"), false, None);
    }
    ("WHITE", None, false, None)
}

fn eval_candidate_conjunction(
    corpus: &CorpusMatrix,
    cands: &[String],
) -> Result<BTreeMap<String, JsonVal>, String> {
    let mut indices = Vec::with_capacity(cands.len());
    for name in cands {
        let idx = corpus
            .predicates
            .iter()
            .position(|p| p == name)
            .ok_or_else(|| format!("unknown candidate predicate: {name}"))?;
        indices.push(idx);
    }
    let instrumented = indices.iter().all(|&i| corpus.instrumented[i]);
    let paksa_hit = u8::from(indices.iter().all(|&i| corpus.paksa.bits[i] == 1));
    let mut sap_words = corpus.sap_pred_words[indices[0]].clone();
    let mut vip_words = corpus.vip_pred_words[indices[0]].clone();
    for &i in &indices[1..] {
        for (dst, &src) in sap_words.iter_mut().zip(corpus.sap_pred_words[i].iter()) {
            *dst &= src;
        }
        for (dst, &src) in vip_words.iter_mut().zip(corpus.vip_pred_words[i].iter()) {
            *dst &= src;
        }
    }
    let stats = SignStats {
        label: cands.join(" & "),
        instrumented,
        paksa_hit,
        sap_words,
        vip_words,
    };
    Ok(evaluate_sign_obj(corpus, &stats))
}

fn parse_candidate_list(obj: &BTreeMap<String, JsonVal>) -> Result<Vec<String>, String> {
    let Some(val) = obj.get("candidate_predicates") else {
        return Ok(Vec::new());
    };
    match val {
        JsonVal::Null => Ok(Vec::new()),
        JsonVal::Arr(arr) => arr
            .iter()
            .map(|v| match v {
                JsonVal::Str(s) => Ok(s.clone()),
                _ => Err("candidate predicate must be string".to_string()),
            })
            .collect(),
        _ => Err("candidate_predicates must be array or null".to_string()),
    }
}

pub fn handle_prove_fault(obj: &BTreeMap<String, JsonVal>) -> Result<JsonVal, String> {
    let corpus = parse_corpus(obj)?;
    let cands = parse_candidate_list(obj)?;
    let mut evals = Vec::with_capacity(corpus.predicates.len());
    let mut tekmeria = Vec::new();
    let mut alibis = Vec::new();
    for i in 0..corpus.predicates.len() {
        let stats = SignStats {
            label: corpus.predicates[i].clone(),
            instrumented: corpus.instrumented[i],
            paksa_hit: corpus.paksa.bits[i],
            sap_words: corpus.sap_pred_words[i].clone(),
            vip_words: corpus.vip_pred_words[i].clone(),
        };
        let ev = evaluate_sign_obj(&corpus, &stats);
        if as_str(&ev, "verdict") == "WHITE" {
            tekmeria.push(JsonVal::Str(corpus.predicates[i].clone()));
        }
        if ev.get("anupalabdhi_alibi") == Some(&JsonVal::Bool(true)) {
            alibis.push(JsonVal::Str(corpus.predicates[i].clone()));
        }
        evals.push(ev);
    }
    build_prove_response(&corpus, evals, tekmeria, alibis, &cands)
}

fn build_prove_response(
    corpus: &CorpusMatrix,
    evals: Vec<BTreeMap<String, JsonVal>>,
    tekmeria: Vec<JsonVal>,
    alibis: Vec<JsonVal>,
    cands: &[String],
) -> Result<JsonVal, String> {
    let (verdict, prim_het, prim_cex, cand_val) = if !cands.is_empty() {
        let cev = eval_candidate_conjunction(corpus, cands)?;
        let v = as_str(&cev, "verdict").to_string();
        let h = cev.get("hetvabhasa").cloned().unwrap_or(JsonVal::Null);
        let c = cev.get("counterexample_trace").cloned().unwrap_or(JsonVal::Null);
        (v, h, c, JsonVal::Obj(cev))
    } else if !tekmeria.is_empty() {
        ("WHITE".to_string(), JsonVal::Null, JsonVal::Null, JsonVal::Null)
    } else {
        let chosen = evals
            .iter()
            .find(|e| {
                e.get("instrumented") == Some(&JsonVal::Bool(true))
                    && e.get("paksa_hit") == Some(&JsonVal::Num(1))
            })
            .unwrap_or(&evals[0]);
        let h = chosen.get("hetvabhasa").cloned().unwrap_or(JsonVal::Null);
        let c = chosen.get("counterexample_trace").cloned().unwrap_or(JsonVal::Null);
        ("BLACK".to_string(), h, c, JsonVal::Null)
    };
    let eval_vals: Vec<JsonVal> = evals.into_iter().map(JsonVal::Obj).collect();
    let mut out = BTreeMap::new();
    out.insert("anupalabdhi_alibis".into(), JsonVal::Arr(alibis));
    out.insert("candidate_evaluation".into(), cand_val);
    out.insert("evaluations".into(), JsonVal::Arr(eval_vals));
    out.insert("ok".into(), JsonVal::Bool(true));
    out.insert("primary_counterexample".into(), prim_cex);
    out.insert("primary_hetvabhasa".into(), prim_het);
    out.insert("tekmerion_predicates".into(), JsonVal::Arr(tekmeria));
    out.insert("verdict".into(), JsonVal::Str(verdict));
    let receipt = sha256_hex(JsonVal::Obj(out.clone()).to_canonical_json().as_bytes());
    out.insert("receipt_sha256".into(), JsonVal::Str(receipt));
    Ok(JsonVal::Obj(out))
}

pub fn handle_synth_conjunction(obj: &BTreeMap<String, JsonVal>) -> Result<JsonVal, String> {
    let corpus = parse_corpus(obj)?;
    let max_cap = as_opt_i64(obj, "max_paksa_preds")
        .unwrap_or(DEFAULT_MAX_PAKSA_PREDS as i64)
        .max(1) as usize;
    let active: Vec<usize> = (0..corpus.predicates.len())
        .filter(|&i| corpus.instrumented[i] && corpus.paksa.bits[i] == 1)
        .collect();
    if active.len() > max_cap {
        return Ok(build_synth_response(
            active.len(),
            max_cap,
            Vec::new(),
            Vec::new(),
            "BLACK",
            Some("MAX_PAKSA_PREDS_EXCEEDED"),
        ));
    }
    let (singles, conjunctive) = find_conjunctive_implicants(&corpus, &active);
    let has_any = !singles.is_empty() || !conjunctive.is_empty();
    let (verdict, err_code) = if has_any {
        ("WHITE", None)
    } else {
        ("BLACK", Some("NO_TEKMERION_CONJUNCTION_FOUND"))
    };
    Ok(build_synth_response(
        active.len(),
        max_cap,
        singles,
        conjunctive,
        verdict,
        err_code,
    ))
}

fn find_conjunctive_implicants(
    corpus: &CorpusMatrix,
    active: &[usize],
) -> (Vec<JsonVal>, Vec<JsonVal>) {
    let mut singles = Vec::new();
    let mut non_single = Vec::new();
    for &i in active {
        let sap = popcount_words(&corpus.sap_pred_words[i]);
        let vip = popcount_words(&corpus.vip_pred_words[i]);
        if sap >= 1 && vip == 0 {
            singles.push(JsonVal::Str(corpus.predicates[i].clone()));
        } else {
            non_single.push(i);
        }
    }
    let mut conjunctive = Vec::new();
    for (pos_a, &i) in non_single.iter().enumerate() {
        for &j in &non_single[pos_a + 1..] {
            if let Some(sap_and) = check_pair_tekmerion(corpus, i, j) {
                let mut entry = BTreeMap::new();
                entry.insert(
                    "predicates".into(),
                    JsonVal::Arr(vec![
                        JsonVal::Str(corpus.predicates[i].clone()),
                        JsonVal::Str(corpus.predicates[j].clone()),
                    ]),
                );
                entry.insert("sapaksa_hits".into(), JsonVal::Num(sap_and as i64));
                entry.insert("vipaksa_hits".into(), JsonVal::Num(0));
                conjunctive.push(JsonVal::Obj(entry));
            }
        }
    }
    (singles, conjunctive)
}

fn check_pair_tekmerion(corpus: &CorpusMatrix, i: usize, j: usize) -> Option<usize> {
    let vip_non_zero = corpus.vip_pred_words[i]
        .iter()
        .zip(corpus.vip_pred_words[j].iter())
        .any(|(&a, &b)| (a & b) != 0);
    if vip_non_zero {
        return None;
    }
    let sap_hits: usize = corpus.sap_pred_words[i]
        .iter()
        .zip(corpus.sap_pred_words[j].iter())
        .map(|(&a, &b)| (a & b).count_ones() as usize)
        .sum();
    (sap_hits >= 1).then_some(sap_hits)
}

fn build_synth_response(
    active_count: usize,
    max_cap: usize,
    singles: Vec<JsonVal>,
    conjunctive: Vec<JsonVal>,
    verdict: &str,
    err_code: Option<&str>,
) -> JsonVal {
    let mut out = BTreeMap::new();
    out.insert("active_paksa_count".into(), JsonVal::Num(active_count as i64));
    out.insert("conjunctive_tekmeria".into(), JsonVal::Arr(conjunctive));
    out.insert(
        "error_code".into(),
        err_code.map_or(JsonVal::Null, |e| JsonVal::Str(e.to_string())),
    );
    out.insert("max_paksa_preds".into(), JsonVal::Num(max_cap as i64));
    out.insert("ok".into(), JsonVal::Bool(true));
    out.insert("single_tekmeria".into(), JsonVal::Arr(singles));
    out.insert("verdict".into(), JsonVal::Str(verdict.to_string()));
    let receipt = sha256_hex(JsonVal::Obj(out.clone()).to_canonical_json().as_bytes());
    out.insert("receipt_sha256".into(), JsonVal::Str(receipt));
    JsonVal::Obj(out)
}
