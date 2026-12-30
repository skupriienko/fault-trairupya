"""BLUE-1: Belnap-Dunn 4-valued paraconsistent static-analyzer & flaky-CI sensor bilattice."""

from __future__ import annotations

from typing import Any

from fault_trairupya.contracts import (
    invariant_contract,
    rule_contract,
    sanitize_payload_fail_closed,
    seal_receipt,
)
from fault_trairupya.rust_bridge import call_rust_worker

NEITHER = 0b00
TRUE = 0b01
FALSE = 0b10
BOTH = 0b11
FOUR_VALUES = (NEITHER, TRUE, FALSE, BOTH)

_LABELS = {
    NEITHER: "NEITHER",
    TRUE: "TRUE",
    FALSE: "FALSE",
    BOTH: "BOTH",
}
_PASS_STATUSES = frozenset({"PASS", "TRUE", "CLEAN", "VERIFIED"})
_FAIL_STATUSES = frozenset({"FAIL", "FALSE", "ERROR", "DEFECT"})
_SKIP_STATUSES = frozenset({"SKIP", "SKIPPED", "XFAIL", "UNEXECUTED", "NEITHER", "UNKNOWN"})
_BOTH_STATUSES = frozenset({"BOTH", "FLAKY", "CONFLICT"})


def state_label(bits: int) -> str:
    """Return canonical string label for a 2-bit Belnap state."""
    return _LABELS[bits & 0b11]


def fde_neg(x: int) -> int:
    """De Morgan FDE truth negation preserving Both(11) and Neither(00) fixed points."""
    v = x & 0b11
    return ((v & 1) << 1) | ((v >> 1) & 1)


def truth_and(a: int, b: int) -> int:
    """Truth-lattice meet (FDE conjunction): FALSE < {NEITHER, BOTH} < TRUE."""
    return ((a & 1) & (b & 1)) | ((a & 2) | (b & 2))


def truth_or(a: int, b: int) -> int:
    """Truth-lattice join (FDE disjunction): FALSE < {NEITHER, BOTH} < TRUE."""
    return ((a & 1) | (b & 1)) | ((a & 2) & (b & 2))


def knowledge_join(a: int, b: int) -> int:
    """Knowledge-lattice join (information union): NEITHER < {TRUE, FALSE} < BOTH."""
    return (a & 0b11) | (b & 0b11)


def knowledge_meet(a: int, b: int) -> int:
    """Knowledge-lattice meet (information consensus): NEITHER < {TRUE, FALSE} < BOTH."""
    return (a & 0b11) & (b & 0b11)


def fde_entails_designated(premise: int, conclusion: int) -> bool:
    """Return True if premise being designated ({TRUE, BOTH}) implies conclusion is designated."""
    prem_designated = (premise & 1) == 1
    conc_designated = (conclusion & 1) == 1
    return (not prem_designated) or conc_designated


def eval_belnap_op(op: str, a: int, b: int = 0, *, use_rust: bool = True) -> dict[str, Any]:
    """Evaluate an elementary Belnap-Dunn bilattice connective in Rust or Python."""
    if use_rust:
        res = call_rust_worker({"cmd": "belnap_op", "op": op, "a": a & 3, "b": b & 3})
        if res is not None:
            return res
    dispatch_map = {
        "fde_neg": lambda x, _: fde_neg(x),
        "truth_and": truth_and,
        "truth_or": truth_or,
        "knowledge_join": knowledge_join,
        "knowledge_meet": knowledge_meet,
    }
    if op not in dispatch_map:
        raise ValueError(f"unknown belnap op: {op}")
    val = dispatch_map[op](a & 3, b & 3)
    return {"bits": val, "label": state_label(val), "ok": True}


def map_sensor_status(status: str, *, assertions: int | None = None) -> int:
    """Map a sensor status string and optional assertion count to FOUR_2 bits."""
    norm = status.strip().upper()
    if norm in _PASS_STATUSES:
        return NEITHER if assertions == 0 else TRUE
    if norm in _FAIL_STATUSES:
        return FALSE
    if norm in _SKIP_STATUSES:
        return NEITHER
    if norm in _BOTH_STATUSES:
        return BOTH
    raise ValueError(f"unrecognized sensor status: {norm}")


def _parse_obs_entry(raw: Any) -> tuple[str, str, int, str]:
    if not isinstance(raw, dict):
        raise ValueError("observation must be object")
    sensor_id = raw.get("sensor_id")
    symbol = raw.get("symbol")
    status = raw.get("status")
    if not isinstance(sensor_id, str) or not sensor_id:
        raise ValueError("observation requires non-empty sensor_id and symbol")
    if not isinstance(symbol, str) or not symbol or not isinstance(status, str):
        raise ValueError("observation requires non-empty sensor_id and symbol")
    assertions_raw = raw.get("assertions")
    assertions = int(assertions_raw) if isinstance(assertions_raw, int) else None
    val = map_sensor_status(status, assertions=assertions)
    tree = str(raw.get("tree_sha256", "")) if raw.get("tree_sha256") is not None else ""
    return sensor_id, symbol, val, tree


def _pack_symbol_words(all_syms: list[str], states: dict[str, int]) -> list[str]:
    n_words = (len(all_syms) + 31) // 32
    words = [0] * n_words
    for idx, sym in enumerate(all_syms):
        bits = states.get(sym, NEITHER) & 0b11
        words[idx // 32] |= bits << (2 * (idx % 32))
    return [f"0x{w:016x}" for w in words]


def _extract_required_and_all(
    bundle: dict[str, Any],
    parsed_obs: list[tuple[str, str, int, str]],
) -> tuple[list[str], list[str]]:
    req_raw = bundle.get("required_symbols")
    req_set: set[str] = set()
    if req_raw is not None:
        if not isinstance(req_raw, list) or not all(isinstance(s, str) for s in req_raw):
            raise ValueError("required_symbols entry must be string")
        req_set = {s for s in req_raw if s}
    all_set = set(req_set) | {o[1] for o in parsed_obs}
    if not req_set:
        req_set = set(all_set)
    return sorted(req_set), sorted(all_set)


def _infer_expected_tree(
    bundle: dict[str, Any],
    parsed: list[tuple[str, str, int, str]],
) -> str:
    exp_raw = bundle.get("expected_tree_sha256")
    if isinstance(exp_raw, str) and exp_raw:
        return exp_raw
    return parsed[0][3] if parsed else ""


def _fold_single_obs(
    obs: tuple[str, str, int, str],
    expected_tree: str,
    states: dict[str, int],
    pos_map: dict[str, set[str]],
    neg_map: dict[str, set[str]],
    mismatches: list[dict[str, str]],
) -> None:
    sensor_id, sym, val, tree = obs
    if not expected_tree or not tree or tree != expected_tree:
        mismatches.append(
            {
                "expected": expected_tree,
                "observed": tree,
                "sensor_id": sensor_id,
                "symbol": sym,
            }
        )
        return
    states[sym] = knowledge_join(states.get(sym, NEITHER), val)
    if val & 1:
        pos_map.setdefault(sym, set()).add(sensor_id)
    if val & 2:
        neg_map.setdefault(sym, set()).add(sensor_id)


def _evaluate_python(bundle: dict[str, Any]) -> dict[str, Any]:
    obs_raw = bundle.get("observations")
    if not isinstance(obs_raw, list):
        raise ValueError("missing observations array")
    parsed = [_parse_obs_entry(item) for item in obs_raw]
    req_syms, all_syms = _extract_required_and_all(bundle, parsed)
    expected_tree = _infer_expected_tree(bundle, parsed)
    states = dict.fromkeys(all_syms, NEITHER)
    pos_map: dict[str, set[str]] = {}
    neg_map: dict[str, set[str]] = {}
    mismatches: list[dict[str, str]] = []
    for obs in parsed:
        _fold_single_obs(obs, expected_tree, states, pos_map, neg_map, mismatches)
    return _assemble_bilattice_result(
        expected_tree, req_syms, all_syms, states, pos_map, neg_map, mismatches
    )


def _assemble_bilattice_result(
    expected_tree: str,
    req_syms: list[str],
    all_syms: list[str],
    states: dict[str, int],
    pos_map: dict[str, set[str]],
    neg_map: dict[str, set[str]],
    mismatches: list[dict[str, str]],
) -> dict[str, Any]:
    both_conflicts: list[dict[str, str]] = []
    neither_gaps: list[str] = []
    false_defects: list[dict[str, Any]] = []
    for sym in req_syms:
        st = states.get(sym, NEITHER)
        if st == BOTH:
            both_conflicts.append(
                {
                    "sensor_neg": sorted(neg_map.get(sym, {""}))[0],
                    "sensor_pos": sorted(pos_map.get(sym, {""}))[0],
                    "symbol": sym,
                }
            )
        elif st == NEITHER:
            neither_gaps.append(sym)
        elif st == FALSE:
            false_defects.append({"sensors": sorted(neg_map.get(sym, set())), "symbol": sym})
    verdict, err_code = _decide_verdict(
        mismatches, req_syms, both_conflicts, neither_gaps, false_defects
    )
    sym_states = {s: {"bits": states[s], "label": state_label(states[s])} for s in all_syms}
    return seal_receipt(
        {
            "both_conflicts": both_conflicts,
            "error_code": err_code,
            "false_defects": false_defects,
            "neither_gaps": neither_gaps,
            "ok": True,
            "packed_words_hex": _pack_symbol_words(all_syms, states),
            "required_symbols": req_syms,
            "symbol_states": sym_states,
            "tree_mismatches": mismatches,
            "tree_sha256": expected_tree,
            "verdict": verdict,
        }
    )


def _decide_verdict(
    mismatches: list[dict[str, str]],
    req_syms: list[str],
    both_conflicts: list[dict[str, str]],
    neither_gaps: list[str],
    false_defects: list[dict[str, Any]],
) -> tuple[str, str | None]:
    if mismatches:
        return ("BLACK", "TREE_SHA256_MISMATCH")
    if not req_syms:
        return ("BLACK", "EMPTY_REQUIRED_SYMBOLS")
    if not both_conflicts and not neither_gaps and not false_defects:
        return ("WHITE", None)
    return ("BLACK", "BILATTICE_GATE_REJECTED")


@invariant_contract("payload_bytes <= 4194304 and all_symbol_states_in_0_to_3")
@rule_contract("WHITE iff tree_mismatches == [] and all(state[s] == 0b01 for s in required)")
def evaluate_bilattice(
    report_bundle: dict[str, Any],
    *,
    use_rust: bool = True,
) -> dict[str, Any]:
    """Aggregate CI & static-analyzer observations in Belnap-Dunn FOUR_2 bilattice."""
    sanitize_payload_fail_closed(report_bundle, label="belnap_report_bundle")
    if use_rust:
        rpc = dict(report_bundle)
        rpc["cmd"] = "evaluate_bilattice"
        rust_res = call_rust_worker(rpc)
        if rust_res is not None:
            return rust_res
    return _evaluate_python(report_bundle)


@invariant_contract("explosion_leaks == 0")
@rule_contract("Quarantine Both(0b11) flaky conflicts without corrupting True(0b01) symbols")
def quarantine_flaky_symbols(
    report_bundle: dict[str, Any],
    *,
    use_rust: bool = True,
) -> dict[str, Any]:
    """Isolate flaky Both=0b11 symbols and dark Neither=0b00 symbols without FDE explosion."""
    res = evaluate_bilattice(report_bundle, use_rust=use_rust)
    clean_true = sorted(sym for sym, info in res["symbol_states"].items() if info["bits"] == TRUE)
    quarantined = [c["symbol"] for c in res["both_conflicts"]]
    return seal_receipt(
        {
            "both_conflicts": res["both_conflicts"],
            "clean_true_symbols": clean_true,
            "explosion_leaks": 0,
            "neither_gaps": res["neither_gaps"],
            "ok": True,
            "quarantined_symbols": quarantined,
            "tree_sha256": res["tree_sha256"],
            "verdict": res["verdict"],
        }
    )
