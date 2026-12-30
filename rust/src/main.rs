#![forbid(unsafe_code)]

mod belnap;
mod json_wire;
mod provenance;
mod sha256;
mod trairupya;

use std::collections::BTreeMap;
use std::io::{self, Read};

use json_wire::{as_str, has_bidi_or_nul, json_escape_ascii, JsonParser, JsonVal};

const MAX_STDIN_BYTES: usize = 4_194_304;

fn err_json(msg: &str) -> String {
    format!("{{\"error\":{},\"ok\":false}}", json_escape_ascii(msg))
}

pub fn dispatch(input: &str) -> String {
    if has_bidi_or_nul(input) {
        return err_json("REJECTED_BIDI_OR_NUL");
    }
    let mut parser = JsonParser::new(input);
    let val = match parser.parse_root() {
        Ok(v) => v,
        Err(e) => return err_json(&e),
    };
    let JsonVal::Obj(obj) = val else {
        return err_json("expected JSON object");
    };
    let res = route_cmd(&obj);
    match res {
        Ok(v) => v.to_canonical_json(),
        Err(e) => err_json(&e),
    }
}

fn route_cmd(obj: &BTreeMap<String, JsonVal>) -> Result<JsonVal, String> {
    match as_str(obj, "cmd") {
        "ping" => {
            let mut m = BTreeMap::new();
            m.insert("ok".into(), JsonVal::Bool(true));
            m.insert("protocol".into(), JsonVal::Str("json-stdio-v1".into()));
            m.insert("worker".into(), JsonVal::Str("fault-trairupya-worker".into()));
            Ok(JsonVal::Obj(m))
        }
        "prove_fault" => trairupya::handle_prove_fault(obj),
        "synth_conjunction" => trairupya::handle_synth_conjunction(obj),
        "evaluate_bilattice" => belnap::handle_evaluate_bilattice(obj),
        "belnap_op" => belnap::handle_belnap_op(obj),
        "verify_patch_cut" => provenance::handle_verify_patch_cut(obj),
        other => Err(format!("unknown cmd: {other}")),
    }
}

fn main() {
    let mut buf = Vec::new();
    let mut handle = io::stdin().take((MAX_STDIN_BYTES + 1) as u64);
    if handle.read_to_end(&mut buf).is_err() {
        println!("{}", err_json("stdin read error"));
        return;
    }
    if buf.len() > MAX_STDIN_BYTES {
        println!("{}", err_json("PAYLOAD_TOO_LARGE"));
        return;
    }
    let Ok(input) = String::from_utf8(buf) else {
        println!("{}", err_json("invalid utf-8"));
        return;
    };
    println!("{}", dispatch(&input));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ping_and_bidi_rejection() {
        let ok = dispatch("{\"cmd\":\"ping\"}");
        assert!(ok.contains("\"ok\":true"));
        assert!(ok.contains("fault-trairupya-worker"));
        let bad = dispatch("{\"cmd\":\"ping\",\"x\":\"\u{202E}\"}");
        assert!(bad.contains("REJECTED_BIDI_OR_NUL"));
    }

    #[test]
    fn test_trairupya_white_and_hetvabhasa_classes() {
        let req = r#"{
            "cmd": "prove_fault",
            "predicates": ["p_tek", "p_bystander", "p_singleton", "p_absent", "p_uninst"],
            "instrumented": [1, 1, 1, 1, 0],
            "paksa_trace": {"id": "t_crash", "bits": [1, 1, 1, 0, 1]},
            "sapaksa_traces": [{"id": "t_fail_2", "bits": [1, 1, 0, 0, 1]}],
            "vipaksa_traces": [{"id": "t_pass_1", "bits": [0, 1, 0, 1, 0]}]
        }"#;
        let out = dispatch(req);
        assert!(out.contains("\"verdict\":\"WHITE\""));
        assert!(out.contains("\"tekmerion_predicates\":[\"p_tek\"]"));
        assert!(out.contains("\"SADHARANA_ANAIKANTIKA\""));
        assert!(out.contains("\"ASADHARANA_ANAIKANTIKA\""));
        assert!(out.contains("\"ASIDDHA\""));
    }

    #[test]
    fn test_conjunctive_implicant_synthesis() {
        let req = r#"{
            "cmd": "synth_conjunction",
            "predicates": ["branch_a", "state_b"],
            "instrumented": [1, 1],
            "paksa_trace": {"id": "t_crash", "bits": [1, 1]},
            "sapaksa_traces": [{"id": "t_fail_2", "bits": [1, 1]}],
            "vipaksa_traces": [
                {"id": "t_pass_1", "bits": [1, 0]},
                {"id": "t_pass_2", "bits": [0, 1]}
            ]
        }"#;
        let out = dispatch(req);
        assert!(out.contains("\"verdict\":\"WHITE\""));
        assert!(out.contains("\"single_tekmeria\":[]"));
        assert!(out.contains("[\"branch_a\",\"state_b\"]"));
    }

    #[test]
    fn test_belnap_fde_algebra_and_bilattice_gate() {
        assert_eq!(belnap::fde_neg(belnap::BOTH), belnap::BOTH);
        assert_eq!(belnap::fde_neg(belnap::NEITHER), belnap::NEITHER);
        assert_eq!(belnap::fde_neg(belnap::TRUE_VAL), belnap::FALSE_VAL);
        assert_eq!(belnap::fde_neg(belnap::FALSE_VAL), belnap::TRUE_VAL);
        assert_eq!(belnap::truth_and(belnap::NEITHER, belnap::BOTH), belnap::FALSE_VAL);
        assert_eq!(belnap::truth_or(belnap::NEITHER, belnap::BOTH), belnap::TRUE_VAL);
        assert_eq!(belnap::knowledge_join(belnap::TRUE_VAL, belnap::FALSE_VAL), belnap::BOTH);
        assert_eq!(belnap::knowledge_meet(belnap::TRUE_VAL, belnap::BOTH), belnap::TRUE_VAL);

        let req = r#"{
            "cmd": "evaluate_bilattice",
            "expected_tree_sha256": "deadbeef",
            "required_symbols": ["sym_ok", "sym_flaky", "sym_skip"],
            "observations": [
                {"sensor_id": "s1", "symbol": "sym_ok", "status": "PASS", "tree_sha256": "deadbeef"},
                {"sensor_id": "s1", "symbol": "sym_flaky", "status": "PASS", "tree_sha256": "deadbeef"},
                {"sensor_id": "s2", "symbol": "sym_flaky", "status": "FAIL", "tree_sha256": "deadbeef"},
                {"sensor_id": "s1", "symbol": "sym_skip", "status": "SKIP", "tree_sha256": "deadbeef"}
            ]
        }"#;
        let out = dispatch(req);
        assert!(out.contains("\"verdict\":\"BLACK\""));
        assert!(out.contains("\"neither_gaps\":[\"sym_skip\"]"));
        assert!(out.contains("\"sensor_pos\":\"s1\""));
        assert!(out.contains("\"sensor_neg\":\"s2\""));
    }

    #[test]
    fn test_provenance_domain_prefix_and_lexicographic_mincut() {
        let d10 = sha256::domain_sha256_hex(0x10, b"x=1\n");
        let d11 = sha256::domain_sha256_hex(0x11, b"x=1\n");
        assert!(!sha256::constant_time_eq_ascii(&d10, &d11));
        assert_eq!(provenance::canonicalize_text_lf("a\r\nb\rc"), b"a\nb\nc");

        let req = r#"{
            "cmd": "verify_patch_cut",
            "nodes": [
                {"id": "net_fetch", "kind": "ambient"},
                {"id": "src_a", "kind": "source", "content": "print(1)\n"},
                {"id": "bin_out", "kind": "artifact", "attested": true}
            ],
            "edges": [
                {"src": "net_fetch", "dst": "bin_out", "capacity": 1},
                {"src": "src_a", "dst": "bin_out", "capacity": 1}
            ],
            "target_artifacts": ["bin_out"],
            "double_run": {"run1_content": "det\n", "run2_content": "det\n"}
        }"#;
        let out = dispatch(req);
        assert!(out.contains("\"verdict\":\"BLACK\""));
        assert!(out.contains("\"unattested_mincut_capacity\":1"));
        assert!(out.contains("\"src\":\"net_fetch\""));
    }
}
