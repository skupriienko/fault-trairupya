use std::collections::{BTreeMap, BTreeSet};

use crate::json_wire::{as_opt_i64, as_str, JsonVal};
use crate::sha256::sha256_hex;

pub const NEITHER: u8 = 0b00;
pub const TRUE_VAL: u8 = 0b01;
pub const FALSE_VAL: u8 = 0b10;
pub const BOTH: u8 = 0b11;

pub fn fde_neg(x: u8) -> u8 {
    let v = x & 0b11;
    ((v & 1) << 1) | ((v >> 1) & 1)
}

pub fn truth_and(a: u8, b: u8) -> u8 {
    ((a & 1) & (b & 1)) | ((a & 2) | (b & 2))
}

pub fn truth_or(a: u8, b: u8) -> u8 {
    ((a & 1) | (b & 1)) | ((a & 2) & (b & 2))
}

pub fn knowledge_join(a: u8, b: u8) -> u8 {
    (a & 0b11) | (b & 0b11)
}

pub fn knowledge_meet(a: u8, b: u8) -> u8 {
    (a & 0b11) & (b & 0b11)
}

pub fn handle_belnap_op(obj: &BTreeMap<String, JsonVal>) -> Result<JsonVal, String> {
    let a = (as_opt_i64(obj, "a").ok_or_else(|| "missing a".to_string())? & 3) as u8;
    let b = (as_opt_i64(obj, "b").unwrap_or(0) & 3) as u8;
    let res = match as_str(obj, "op") {
        "fde_neg" => fde_neg(a),
        "truth_and" => truth_and(a, b),
        "truth_or" => truth_or(a, b),
        "knowledge_join" => knowledge_join(a, b),
        "knowledge_meet" => knowledge_meet(a, b),
        other => return Err(format!("unknown belnap op: {other}")),
    };
    let mut out = BTreeMap::new();
    out.insert("bits".into(), JsonVal::Num(i64::from(res)));
    out.insert("label".into(), JsonVal::Str(state_label(res).to_string()));
    out.insert("ok".into(), JsonVal::Bool(true));
    Ok(JsonVal::Obj(out))
}

fn state_label(v: u8) -> &'static str {
    match v & 0b11 {
        0 => "NEITHER",
        1 => "TRUE",
        2 => "FALSE",
        _ => "BOTH",
    }
}

fn map_sensor_status(status: &str, assertions: Option<i64>) -> Result<u8, String> {
    let norm = status.trim().to_ascii_uppercase();
    match norm.as_str() {
        "PASS" | "TRUE" | "CLEAN" | "VERIFIED" => {
            if assertions == Some(0) {
                Ok(NEITHER)
            } else {
                Ok(TRUE_VAL)
            }
        }
        "FAIL" | "FALSE" | "ERROR" | "DEFECT" => Ok(FALSE_VAL),
        "SKIP" | "SKIPPED" | "XFAIL" | "UNEXECUTED" | "NEITHER" | "UNKNOWN" => Ok(NEITHER),
        "BOTH" | "FLAKY" | "CONFLICT" => Ok(BOTH),
        other => Err(format!("unrecognized sensor status: {other}")),
    }
}

struct ObsRecord {
    sensor_id: String,
    symbol: String,
    val: u8,
    tree_sha256: String,
}

fn parse_observations(obj: &BTreeMap<String, JsonVal>) -> Result<Vec<ObsRecord>, String> {
    let Some(JsonVal::Arr(arr)) = obj.get("observations") else {
        return Err("missing observations array".to_string());
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let JsonVal::Obj(m) = item else {
            return Err("observation must be object".to_string());
        };
        let sensor_id = as_str(m, "sensor_id").to_string();
        let symbol = as_str(m, "symbol").to_string();
        if sensor_id.is_empty() || symbol.is_empty() {
            return Err("observation requires non-empty sensor_id and symbol".to_string());
        }
        let val = map_sensor_status(as_str(m, "status"), as_opt_i64(m, "assertions"))?;
        let tree_sha256 = as_str(m, "tree_sha256").to_string();
        out.push(ObsRecord {
            sensor_id,
            symbol,
            val,
            tree_sha256,
        });
    }
    Ok(out)
}

fn parse_required_symbols(
    obj: &BTreeMap<String, JsonVal>,
    obs: &[ObsRecord],
) -> Result<(BTreeSet<String>, BTreeSet<String>), String> {
    let mut req = BTreeSet::new();
    if let Some(JsonVal::Arr(arr)) = obj.get("required_symbols") {
        for item in arr {
            let JsonVal::Str(s) = item else {
                return Err("required_symbols entry must be string".to_string());
            };
            if !s.is_empty() {
                req.insert(s.clone());
            }
        }
    }
    let mut all_syms = req.clone();
    for o in obs {
        all_syms.insert(o.symbol.clone());
    }
    if req.is_empty() {
        req = all_syms.clone();
    }
    Ok((req, all_syms))
}

fn pack_symbol_words(all_syms: &BTreeSet<String>, states: &BTreeMap<String, u8>) -> Vec<JsonVal> {
    let n_words = all_syms.len().div_ceil(32);
    let mut words = vec![0u64; n_words];
    for (idx, sym) in all_syms.iter().enumerate() {
        let bits = u64::from(*states.get(sym).unwrap_or(&0) & 0b11);
        words[idx / 32] |= bits << (2 * (idx % 32));
    }
    words
        .into_iter()
        .map(|w| JsonVal::Str(format!("0x{w:016x}")))
        .collect()
}

pub fn handle_evaluate_bilattice(obj: &BTreeMap<String, JsonVal>) -> Result<JsonVal, String> {
    let obs = parse_observations(obj)?;
    let (req_syms, all_syms) = parse_required_symbols(obj, &obs)?;
    let expected_tree = {
        let exp = as_str(obj, "expected_tree_sha256");
        if !exp.is_empty() {
            exp.to_string()
        } else {
            obs.first().map_or_else(String::new, |o| o.tree_sha256.clone())
        }
    };
    let mut mismatches = Vec::new();
    let mut states: BTreeMap<String, u8> = all_syms.iter().map(|s| (s.clone(), NEITHER)).collect();
    let mut pos_map: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut neg_map: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for o in &obs {
        if expected_tree.is_empty() || o.tree_sha256.is_empty() || o.tree_sha256 != expected_tree {
            let mut mm = BTreeMap::new();
            mm.insert("expected".into(), JsonVal::Str(expected_tree.clone()));
            mm.insert("observed".into(), JsonVal::Str(o.tree_sha256.clone()));
            mm.insert("sensor_id".into(), JsonVal::Str(o.sensor_id.clone()));
            mm.insert("symbol".into(), JsonVal::Str(o.symbol.clone()));
            mismatches.push(JsonVal::Obj(mm));
        } else {
            let cur = states.entry(o.symbol.clone()).or_insert(NEITHER);
            *cur = knowledge_join(*cur, o.val);
            if (o.val & 1) != 0 {
                pos_map.entry(o.symbol.clone()).or_default().insert(o.sensor_id.clone());
            }
            if (o.val & 2) != 0 {
                neg_map.entry(o.symbol.clone()).or_default().insert(o.sensor_id.clone());
            }
        }
    }
    Ok(build_bilattice_response(
        &expected_tree,
        &req_syms,
        &all_syms,
        &states,
        &pos_map,
        &neg_map,
        mismatches,
    ))
}

fn build_bilattice_response(
    expected_tree: &str,
    req_syms: &BTreeSet<String>,
    all_syms: &BTreeSet<String>,
    states: &BTreeMap<String, u8>,
    pos_map: &BTreeMap<String, BTreeSet<String>>,
    neg_map: &BTreeMap<String, BTreeSet<String>>,
    mismatches: Vec<JsonVal>,
) -> JsonVal {
    let mut both_conflicts = Vec::new();
    let mut neither_gaps = Vec::new();
    let mut false_defects = Vec::new();
    for sym in req_syms {
        match *states.get(sym).unwrap_or(&NEITHER) {
            BOTH => {
                let s_pos = pos_map
                    .get(sym)
                    .and_then(|s| s.iter().next())
                    .cloned()
                    .unwrap_or_default();
                let s_neg = neg_map
                    .get(sym)
                    .and_then(|s| s.iter().next())
                    .cloned()
                    .unwrap_or_default();
                let mut m = BTreeMap::new();
                m.insert("sensor_neg".into(), JsonVal::Str(s_neg));
                m.insert("sensor_pos".into(), JsonVal::Str(s_pos));
                m.insert("symbol".into(), JsonVal::Str(sym.clone()));
                both_conflicts.push(JsonVal::Obj(m));
            }
            NEITHER => neither_gaps.push(JsonVal::Str(sym.clone())),
            FALSE_VAL => {
                let sensors: Vec<JsonVal> = neg_map
                    .get(sym)
                    .map(|s| s.iter().cloned().map(JsonVal::Str).collect())
                    .unwrap_or_default();
                let mut m = BTreeMap::new();
                m.insert("sensors".into(), JsonVal::Arr(sensors));
                m.insert("symbol".into(), JsonVal::Str(sym.clone()));
                false_defects.push(JsonVal::Obj(m));
            }
            _ => {}
        }
    }
    let (verdict, err_code) = decide_bilattice_verdict(
        &mismatches,
        req_syms,
        &both_conflicts,
        &neither_gaps,
        &false_defects,
    );
    let sym_map: BTreeMap<String, JsonVal> = all_syms
        .iter()
        .map(|s| {
            let v = *states.get(s).unwrap_or(&NEITHER);
            let mut info = BTreeMap::new();
            info.insert("bits".into(), JsonVal::Num(i64::from(v)));
            info.insert("label".into(), JsonVal::Str(state_label(v).to_string()));
            (s.clone(), JsonVal::Obj(info))
        })
        .collect();
    let mut out = BTreeMap::new();
    out.insert("both_conflicts".into(), JsonVal::Arr(both_conflicts));
    out.insert(
        "error_code".into(),
        err_code.map_or(JsonVal::Null, |e| JsonVal::Str(e.to_string())),
    );
    out.insert("false_defects".into(), JsonVal::Arr(false_defects));
    out.insert("neither_gaps".into(), JsonVal::Arr(neither_gaps));
    out.insert("ok".into(), JsonVal::Bool(true));
    out.insert(
        "packed_words_hex".into(),
        JsonVal::Arr(pack_symbol_words(all_syms, states)),
    );
    out.insert(
        "required_symbols".into(),
        JsonVal::Arr(req_syms.iter().cloned().map(JsonVal::Str).collect()),
    );
    out.insert("symbol_states".into(), JsonVal::Obj(sym_map));
    out.insert("tree_mismatches".into(), JsonVal::Arr(mismatches));
    out.insert("tree_sha256".into(), JsonVal::Str(expected_tree.to_string()));
    out.insert("verdict".into(), JsonVal::Str(verdict.to_string()));
    let receipt = sha256_hex(JsonVal::Obj(out.clone()).to_canonical_json().as_bytes());
    out.insert("receipt_sha256".into(), JsonVal::Str(receipt));
    JsonVal::Obj(out)
}

fn decide_bilattice_verdict<'a>(
    mismatches: &[JsonVal],
    req_syms: &BTreeSet<String>,
    both_conflicts: &[JsonVal],
    neither_gaps: &[JsonVal],
    false_defects: &[JsonVal],
) -> (&'a str, Option<&'a str>) {
    if !mismatches.is_empty() {
        return ("BLACK", Some("TREE_SHA256_MISMATCH"));
    }
    if req_syms.is_empty() {
        return ("BLACK", Some("EMPTY_REQUIRED_SYMBOLS"));
    }
    if both_conflicts.is_empty() && neither_gaps.is_empty() && false_defects.is_empty() {
        ("WHITE", None)
    } else {
        ("BLACK", Some("BILATTICE_GATE_REJECTED"))
    }
}
