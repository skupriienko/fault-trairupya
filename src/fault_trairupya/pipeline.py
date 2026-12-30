"""Unified GREEN + BLUE-1 + BLUE-2 deductive debugging and AI-patch certification pipeline."""

from __future__ import annotations

from typing import Any

from fault_trairupya.belnap_ci import evaluate_bilattice
from fault_trairupya.build_provenance import verify_patch_provenance_cut
from fault_trairupya.contracts import (
    invariant_contract,
    rule_contract,
    sanitize_payload_fail_closed,
    seal_receipt,
)
from fault_trairupya.trairupya_fault import (
    prove_fault_localization,
    synthesize_conjunctive_signs,
)


def _run_trairupya_stage(tr_cfg: dict[str, Any], *, use_rust: bool) -> dict[str, Any]:
    if bool(tr_cfg.get("synth_conjunctions", False)):
        max_preds = int(tr_cfg.get("max_paksa_preds", 2048))
        return synthesize_conjunctive_signs(tr_cfg, max_paksa_preds=max_preds, use_rust=use_rust)
    cands = tr_cfg.get("candidate_predicates")
    cand_list = list(cands) if isinstance(cands, list) else None
    return prove_fault_localization(tr_cfg, candidate_predicates=cand_list, use_rust=use_rust)


@invariant_contract("bundle_bytes <= 4194304")
@rule_contract("WHITE iff trairupya == WHITE and belnap == WHITE and provenance == WHITE")
def certify_patch(
    bundle: dict[str, Any],
    *,
    use_rust: bool = True,
) -> dict[str, Any]:
    """Run the 3-stage deductive certification gate (Trairupya + Belnap-CI + Provenance Cut)."""
    sanitize_payload_fail_closed(bundle, label="certify_patch_bundle")
    tr_in = bundle.get("trairupya")
    bl_in = bundle.get("belnap")
    pr_in = bundle.get("provenance")
    if not isinstance(tr_in, dict) or not isinstance(bl_in, dict) or not isinstance(pr_in, dict):
        raise ValueError("certify_patch bundle requires trairupya, belnap, and provenance objects")

    tr_res = _run_trairupya_stage(tr_in, use_rust=use_rust)
    bl_res = evaluate_bilattice(bl_in, use_rust=use_rust)
    pr_res = verify_patch_provenance_cut(pr_in, use_rust=use_rust)

    stage_map = {
        "trairupya": tr_res,
        "belnap": bl_res,
        "provenance": pr_res,
    }
    failed_stages = [
        name
        for name in ("trairupya", "belnap", "provenance")
        if stage_map[name]["verdict"] != "WHITE"
    ]
    verdict = "WHITE" if not failed_stages else "BLACK"
    return seal_receipt(
        {
            "failed_stages": failed_stages,
            "ok": True,
            "stage_receipts": {k: str(v["receipt_sha256"]) for k, v in stage_map.items()},
            "stage_verdicts": {k: str(v["verdict"]) for k, v in stage_map.items()},
            "stages": stage_map,
            "verdict": verdict,
        }
    )
