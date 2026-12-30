"""GREEN Anchor: Dharmakirti Trairupya & Aristotelian Tekmerion fault-localization prover."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from fault_trairupya.contracts import (
    MAX_PAKSA_PREDS,
    invariant_contract,
    rule_contract,
    sanitize_payload_fail_closed,
    seal_receipt,
)
from fault_trairupya.rust_bridge import call_rust_worker

HETVABHASA_CLASSES = (
    "ASIDDHA",
    "VIRUDDHA",
    "SADHARANA_ANAIKANTIKA",
    "ASADHARANA_ANAIKANTIKA",
)


@dataclass(frozen=True)
class _TraceRow:
    trace_id: str
    bits: tuple[int, ...]
    words: tuple[int, ...]


@dataclass(frozen=True)
class _CorpusMatrix:
    predicates: tuple[str, ...]
    instrumented: tuple[bool, ...]
    paksa: _TraceRow
    vipaksa: tuple[_TraceRow, ...]
    sap_pred_words: tuple[tuple[int, ...], ...]
    vip_pred_words: tuple[tuple[int, ...], ...]


def _pack_u64_words(bits: list[int] | tuple[int, ...]) -> tuple[int, ...]:
    n_words = (len(bits) + 63) // 64
    words = [0] * n_words
    for idx, val in enumerate(bits):
        if val:
            words[idx // 64] |= 1 << (idx % 64)
    return tuple(words)


def _parse_bit(raw: Any) -> int:
    if isinstance(raw, bool):
        return 1 if raw else 0
    if isinstance(raw, int) and raw in (0, 1):
        return raw
    raise ValueError("trace bit must be 0 or 1")


def _parse_trace_row(raw: Any, n_preds: int) -> _TraceRow:
    if not isinstance(raw, dict):
        raise ValueError("trace entry must be object")
    trace_id = raw.get("id")
    if not isinstance(trace_id, str) or not trace_id:
        raise ValueError("trace id must be non-empty")
    bits_raw = raw.get("bits")
    if not isinstance(bits_raw, list) or len(bits_raw) != n_preds:
        raise ValueError("trace bits length mismatch with predicates")
    bits = tuple(_parse_bit(b) for b in bits_raw)
    return _TraceRow(trace_id=trace_id, bits=bits, words=_pack_u64_words(bits))


def _transpose_words(traces: list[_TraceRow], n_preds: int) -> tuple[tuple[int, ...], ...]:
    n_words = (len(traces) + 63) // 64
    matrix = [[0] * n_words for _ in range(n_preds)]
    for t_idx, tr in enumerate(traces):
        word_idx = t_idx // 64
        mask = 1 << (t_idx % 64)
        for p_idx, bit in enumerate(tr.bits):
            if bit:
                matrix[p_idx][word_idx] |= mask
    return tuple(tuple(row) for row in matrix)


def _parse_instrumented(corpus: dict[str, Any], n_preds: int) -> tuple[bool, ...]:
    inst_raw = corpus.get("instrumented")
    if inst_raw is None:
        return (True,) * n_preds
    if not isinstance(inst_raw, list) or len(inst_raw) != n_preds:
        raise ValueError("instrumented length mismatch with predicates")
    return tuple(bool(_parse_bit(x)) for x in inst_raw)


def _parse_corpus(corpus: dict[str, Any]) -> _CorpusMatrix:
    preds_raw = corpus.get("predicates")
    if not isinstance(preds_raw, list) or not preds_raw:
        raise ValueError("predicates array must be non-empty")
    if not all(isinstance(p, str) for p in preds_raw):
        raise ValueError("predicate name must be string")
    preds = tuple(preds_raw)
    n_preds = len(preds)
    instrumented = _parse_instrumented(corpus, n_preds)
    paksa = _parse_trace_row(corpus.get("paksa_trace"), n_preds)
    sap_raw = corpus.get("sapaksa_traces", [])
    vip_raw = corpus.get("vipaksa_traces")
    if not isinstance(sap_raw, list) or not isinstance(vip_raw, list) or not vip_raw:
        raise ValueError("vipaksa_traces must contain at least 1 passing trace")
    sapaksa = [_parse_trace_row(t, n_preds) for t in sap_raw]
    vipaksa = [_parse_trace_row(t, n_preds) for t in vip_raw]
    return _CorpusMatrix(
        predicates=preds,
        instrumented=instrumented,
        paksa=paksa,
        vipaksa=tuple(vipaksa),
        sap_pred_words=_transpose_words(sapaksa, n_preds),
        vip_pred_words=_transpose_words(vipaksa, n_preds),
    )


def _popcount_words(words: tuple[int, ...]) -> int:
    return sum(w.bit_count() for w in words)


def _hamming_words(a: tuple[int, ...], b: tuple[int, ...]) -> int:
    return sum((x ^ y).bit_count() for x, y in zip(a, b, strict=True))


def _nearest_vipaksa_witness(
    paksa_words: tuple[int, ...],
    vipaksa: tuple[_TraceRow, ...],
    hit_words: tuple[int, ...],
) -> tuple[str, int] | None:
    best: tuple[int, str, int] | None = None
    for idx, tr in enumerate(vipaksa):
        if ((hit_words[idx // 64] >> (idx % 64)) & 1) == 0:
            continue
        dist = _hamming_words(paksa_words, tr.words)
        cand = (dist, tr.trace_id, idx)
        if best is None or cand < best:
            best = cand
    return (best[1], best[0]) if best is not None else None


def _evaluate_sign(
    matrix: _CorpusMatrix,
    label: str,
    instrumented: bool,
    paksa_hit: int,
    sap_words: tuple[int, ...],
    vip_words: tuple[int, ...],
) -> dict[str, Any]:
    sap_hits = _popcount_words(sap_words)
    vip_hits = _popcount_words(vip_words)
    verdict, fallacy, alibi, witness = _classify_sign(
        matrix, instrumented, paksa_hit, sap_hits, vip_hits, vip_words
    )
    cex_id = witness[0] if witness is not None else None
    cex_dist = witness[1] if witness is not None else None
    return {
        "anupalabdhi_alibi": alibi,
        "counterexample_trace": cex_id,
        "hamming_distance": cex_dist,
        "hetvabhasa": fallacy,
        "instrumented": instrumented,
        "paksa_hit": paksa_hit,
        "predicate": label,
        "sapaksa_hits": sap_hits,
        "verdict": verdict,
        "vipaksa_hits": vip_hits,
    }


def _classify_sign(
    matrix: _CorpusMatrix,
    instrumented: bool,
    paksa_hit: int,
    sap_hits: int,
    vip_hits: int,
    vip_words: tuple[int, ...],
) -> tuple[str, str | None, bool, tuple[str, int] | None]:
    if not instrumented:
        return ("BLACK", "ASIDDHA", False, None)
    if paksa_hit == 0:
        return ("BLACK", "ASIDDHA", True, None)
    if vip_hits > 0:
        witness = _nearest_vipaksa_witness(matrix.paksa.words, matrix.vipaksa, vip_words)
        fallacy = "SADHARANA_ANAIKANTIKA" if sap_hits >= 1 else "VIRUDDHA"
        return ("BLACK", fallacy, False, witness)
    if sap_hits == 0:
        return ("BLACK", "ASADHARANA_ANAIKANTIKA", False, None)
    return ("WHITE", None, False, None)


def _eval_candidate_conjunction(
    matrix: _CorpusMatrix,
    candidates: list[str],
) -> dict[str, Any]:
    index_map = {name: i for i, name in enumerate(matrix.predicates)}
    indices: list[int] = []
    for name in candidates:
        if name not in index_map:
            raise ValueError(f"unknown candidate predicate: {name}")
        indices.append(index_map[name])
    inst = all(matrix.instrumented[i] for i in indices)
    paksa_hit = 1 if all(matrix.paksa.bits[i] == 1 for i in indices) else 0
    sap = list(matrix.sap_pred_words[indices[0]])
    vip = list(matrix.vip_pred_words[indices[0]])
    for i in indices[1:]:
        sap = [a & b for a, b in zip(sap, matrix.sap_pred_words[i], strict=True)]
        vip = [a & b for a, b in zip(vip, matrix.vip_pred_words[i], strict=True)]
    return _evaluate_sign(matrix, " & ".join(candidates), inst, paksa_hit, tuple(sap), tuple(vip))


def _prove_python(
    corpus: dict[str, Any],
    candidates: list[str],
) -> dict[str, Any]:
    matrix = _parse_corpus(corpus)
    evals: list[dict[str, Any]] = []
    tekmeria: list[str] = []
    alibis: list[str] = []
    for idx, name in enumerate(matrix.predicates):
        ev = _evaluate_sign(
            matrix,
            name,
            matrix.instrumented[idx],
            matrix.paksa.bits[idx],
            matrix.sap_pred_words[idx],
            matrix.vip_pred_words[idx],
        )
        if ev["verdict"] == "WHITE":
            tekmeria.append(name)
        if ev["anupalabdhi_alibi"]:
            alibis.append(name)
        evals.append(ev)
    return _assemble_prove_result(matrix, evals, tekmeria, alibis, candidates)


def _assemble_prove_result(
    matrix: _CorpusMatrix,
    evals: list[dict[str, Any]],
    tekmeria: list[str],
    alibis: list[str],
    candidates: list[str],
) -> dict[str, Any]:
    if candidates:
        cand_ev = _eval_candidate_conjunction(matrix, candidates)
        verdict = str(cand_ev["verdict"])
        prim_het = cand_ev["hetvabhasa"]
        prim_cex = cand_ev["counterexample_trace"]
        cand_out: dict[str, Any] | None = cand_ev
    elif tekmeria:
        verdict, prim_het, prim_cex, cand_out = "WHITE", None, None, None
    else:
        active = [e for e in evals if e["instrumented"] and e["paksa_hit"] == 1]
        chosen = active[0] if active else evals[0]
        verdict = "BLACK"
        prim_het = chosen["hetvabhasa"]
        prim_cex = chosen["counterexample_trace"]
        cand_out = None
    return seal_receipt(
        {
            "anupalabdhi_alibis": alibis,
            "candidate_evaluation": cand_out,
            "evaluations": evals,
            "ok": True,
            "primary_counterexample": prim_cex,
            "primary_hetvabhasa": prim_het,
            "tekmerion_predicates": tekmeria,
            "verdict": verdict,
        }
    )


@invariant_contract("trace_bytes <= 4194304 and num_predicates >= 1 and num_passing_traces >= 1")
@rule_contract(
    "WHITE iff paksa_hit == 1 and sapaksa_hits >= 1 and vipaksa_hits == 0 and instrumented"
)
def prove_fault_localization(
    corpus: dict[str, Any],
    *,
    candidate_predicates: list[str] | None = None,
    use_rust: bool = True,
) -> dict[str, Any]:
    """Prove Dharmakirti Trairupya necessary-sign fault localization over trace bitmatrices."""
    sanitize_payload_fail_closed(corpus, label="trairupya_corpus")
    cands = (
        list(candidate_predicates)
        if candidate_predicates is not None
        else list(corpus.get("candidate_predicates") or [])
    )
    if use_rust:
        rpc = dict(corpus)
        rpc["cmd"] = "prove_fault"
        rpc["candidate_predicates"] = cands
        rust_res = call_rust_worker(rpc)
        if rust_res is not None:
            return rust_res
    return _prove_python(corpus, cands)


def _pair_sapaksa_if_tekmerion(matrix: _CorpusMatrix, i: int, j: int) -> int | None:
    for wa, wb in zip(matrix.vip_pred_words[i], matrix.vip_pred_words[j], strict=True):
        if (wa & wb) != 0:
            return None
    sap_hits = sum(
        (wa & wb).bit_count()
        for wa, wb in zip(matrix.sap_pred_words[i], matrix.sap_pred_words[j], strict=True)
    )
    return sap_hits if sap_hits >= 1 else None


def _synth_python(corpus: dict[str, Any], max_cap: int) -> dict[str, Any]:
    matrix = _parse_corpus(corpus)
    active = [
        i
        for i in range(len(matrix.predicates))
        if matrix.instrumented[i] and matrix.paksa.bits[i] == 1
    ]
    if len(active) > max_cap:
        return seal_receipt(
            {
                "active_paksa_count": len(active),
                "conjunctive_tekmeria": [],
                "error_code": "MAX_PAKSA_PREDS_EXCEEDED",
                "max_paksa_preds": max_cap,
                "ok": True,
                "single_tekmeria": [],
                "verdict": "BLACK",
            }
        )
    singles, conjunctive = _collect_implicants(matrix, active)
    has_any = bool(singles or conjunctive)
    return seal_receipt(
        {
            "active_paksa_count": len(active),
            "conjunctive_tekmeria": conjunctive,
            "error_code": None if has_any else "NO_TEKMERION_CONJUNCTION_FOUND",
            "max_paksa_preds": max_cap,
            "ok": True,
            "single_tekmeria": singles,
            "verdict": "WHITE" if has_any else "BLACK",
        }
    )


def _collect_implicants(
    matrix: _CorpusMatrix,
    active: list[int],
) -> tuple[list[str], list[dict[str, Any]]]:
    singles: list[str] = []
    non_single: list[int] = []
    for idx in active:
        sap = _popcount_words(matrix.sap_pred_words[idx])
        vip = _popcount_words(matrix.vip_pred_words[idx])
        if sap >= 1 and vip == 0:
            singles.append(matrix.predicates[idx])
        else:
            non_single.append(idx)
    conjunctive: list[dict[str, Any]] = []
    for pos_a, i in enumerate(non_single):
        for j in non_single[pos_a + 1 :]:
            sap_and = _pair_sapaksa_if_tekmerion(matrix, i, j)
            if sap_and is not None:
                conjunctive.append(
                    {
                        "predicates": [matrix.predicates[i], matrix.predicates[j]],
                        "sapaksa_hits": sap_and,
                        "vipaksa_hits": 0,
                    }
                )
    return singles, conjunctive


@invariant_contract("active_paksa_preds <= max_paksa_preds and trace_bytes <= 4194304")
@rule_contract("WHITE iff single_tekmeria or conjunctive_tekmeria non-empty")
def synthesize_conjunctive_signs(
    corpus: dict[str, Any],
    *,
    max_paksa_preds: int = MAX_PAKSA_PREDS,
    use_rust: bool = True,
) -> dict[str, Any]:
    """Synthesize minimal size-<=2 conjunctive Trairupya prime implicants with quadratic guard."""
    sanitize_payload_fail_closed(corpus, label="trairupya_conjunction_corpus")
    cap = max(1, int(max_paksa_preds))
    if use_rust:
        rpc = dict(corpus)
        rpc["cmd"] = "synth_conjunction"
        rpc["max_paksa_preds"] = cap
        rust_res = call_rust_worker(rpc)
        if rust_res is not None:
            return rust_res
    return _synth_python(corpus, cap)
