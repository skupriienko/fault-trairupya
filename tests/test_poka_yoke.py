"""Tier-5 AIAG-VDA FMEA Poka-Yoke tests covering all 9 mandated failure modes."""

from __future__ import annotations

import subprocess
import sys

import pytest

from fault_trairupya.belnap_ci import (
    BOTH,
    FALSE,
    NEITHER,
    TRUE,
    evaluate_bilattice,
    fde_neg,
    map_sensor_status,
)
from fault_trairupya.build_provenance import (
    DOMAIN_PATCH_HUNK,
    DOMAIN_SOURCE_BLOB,
    canonicalize_hunk_text,
    domain_sha256_hex,
    run_perturbed_double_build,
    verify_patch_provenance_cut,
)
from fault_trairupya.contracts import MAX_PAKSA_PREDS
from fault_trairupya.trairupya_fault import (
    prove_fault_localization,
    synthesize_conjunctive_signs,
)


def test_poka_yoke_uninstrumented_predicate_blocks_anupalabdhi_alibi() -> None:
    """FMEA-TF-01 [MEDIUM (M)]: Uninstrumented predicates fail closed to ASIDDHA without alibi."""
    corpus = {
        "predicates": ["c_ext::opaque_hook", "py_mod::guarded_branch"],
        "instrumented": [0, 1],
        "paksa_trace": {"id": "t_crash", "bits": [0, 0]},
        "sapaksa_traces": [{"id": "t_fail_2", "bits": [0, 0]}],
        "vipaksa_traces": [{"id": "t_pass_1", "bits": [0, 1]}],
    }
    for use_rust in (True, False):
        res = prove_fault_localization(corpus, use_rust=use_rust)
        assert res["verdict"] == "BLACK"
        assert res["anupalabdhi_alibis"] == ["py_mod::guarded_branch"]
        ev_uninst = res["evaluations"][0]
        assert ev_uninst["predicate"] == "c_ext::opaque_hook"
        assert ev_uninst["hetvabhasa"] == "ASIDDHA"
        assert ev_uninst["anupalabdhi_alibi"] is False


def test_poka_yoke_max_paksa_preds_cap_halts_quadratic_blowup() -> None:
    """FMEA-TF-02 [MEDIUM (M)]: >MAX_PAKSA_PREDS active paksa predicates halts pairwise blowup."""
    n = MAX_PAKSA_PREDS + 1
    corpus = {
        "predicates": [f"bb_{i}" for i in range(n)],
        "instrumented": [1] * n,
        "paksa_trace": {"id": "t_crash", "bits": [1] * n},
        "sapaksa_traces": [{"id": "t_fail_2", "bits": [1] * n}],
        "vipaksa_traces": [{"id": "t_pass_1", "bits": [1] * n}],
    }
    res_r = synthesize_conjunctive_signs(corpus, max_paksa_preds=MAX_PAKSA_PREDS, use_rust=True)
    res_p = synthesize_conjunctive_signs(corpus, max_paksa_preds=MAX_PAKSA_PREDS, use_rust=False)
    assert res_r == res_p
    assert res_r["verdict"] == "BLACK"
    assert res_r["error_code"] == "MAX_PAKSA_PREDS_EXCEEDED"
    assert res_r["active_paksa_count"] == n


def test_poka_yoke_singleton_failure_classified_asadharana_black() -> None:
    """FMEA-TF-03 [LOW (L)]: Singleton failing trace without sapaksa corroboration -> ASADHARANA."""
    corpus = {
        "predicates": ["cosmic_ray_line"],
        "instrumented": [1],
        "paksa_trace": {"id": "t_singleton_crash", "bits": [1]},
        "sapaksa_traces": [],
        "vipaksa_traces": [{"id": "t_pass_1", "bits": [0]}],
    }
    res_r = prove_fault_localization(corpus, use_rust=True)
    res_p = prove_fault_localization(corpus, use_rust=False)
    assert res_r == res_p
    assert res_r["verdict"] == "BLACK"
    assert res_r["tekmerion_predicates"] == []
    assert res_r["primary_hetvabhasa"] == "ASADHARANA_ANAIKANTIKA"


def test_poka_yoke_fde_negation_preserves_both_and_neither_fixed_points() -> None:
    """FMEA-TF-04 [MEDIUM (M)]: FDE negation swaps bit0<->bit1, preserving Both and Neither."""
    assert fde_neg(BOTH) == BOTH
    assert fde_neg(NEITHER) == NEITHER
    assert fde_neg(TRUE) == FALSE
    assert fde_neg(FALSE) == TRUE
    # Demonstrate why bitwise (~BOTH & 3) would be wrong: (~0b11 & 3) == 0b00 != BOTH
    assert fde_neg(BOTH) != (~BOTH & 0b11)


def test_poka_yoke_mismatched_tree_sha256_rejected_black() -> None:
    """FMEA-TF-05 [MEDIUM (M)]: Aggregating observations across different Git trees -> BLACK."""
    bundle = {
        "expected_tree_sha256": "tree_commit_v2",
        "required_symbols": ["api::handler"],
        "observations": [
            {
                "sensor_id": "stale_ci",
                "symbol": "api::handler",
                "status": "FAIL",
                "tree_sha256": "tree_commit_v1",
            },
            {
                "sensor_id": "fresh_ci",
                "symbol": "api::handler",
                "status": "PASS",
                "tree_sha256": "tree_commit_v2",
            },
        ],
    }
    res_r = evaluate_bilattice(bundle, use_rust=True)
    res_p = evaluate_bilattice(bundle, use_rust=False)
    assert res_r == res_p
    assert res_r["verdict"] == "BLACK"
    assert res_r["error_code"] == "TREE_SHA256_MISMATCH"
    assert len(res_r["tree_mismatches"]) == 1


def test_poka_yoke_skipped_sensor_maps_to_neither_0b00() -> None:
    """FMEA-TF-06 [LOW (L)]: Skipped, xfail, or 0-assertion tests map strictly to Neither=0b00."""
    for status in ("SKIP", "SKIPPED", "XFAIL", "UNEXECUTED"):
        assert map_sensor_status(status) == NEITHER
    assert map_sensor_status("PASS", assertions=0) == NEITHER

    bundle = {
        "expected_tree_sha256": "tree_ok",
        "required_symbols": ["pay::settle"],
        "observations": [
            {
                "sensor_id": "pytest",
                "symbol": "pay::settle",
                "status": "SKIPPED",
                "tree_sha256": "tree_ok",
            },
            {
                "sensor_id": "pytest_vacuous",
                "symbol": "pay::settle",
                "status": "PASS",
                "assertions": 0,
                "tree_sha256": "tree_ok",
            },
        ],
    }
    res_r = evaluate_bilattice(bundle, use_rust=True)
    res_p = evaluate_bilattice(bundle, use_rust=False)
    assert res_r == res_p
    assert res_r["verdict"] == "BLACK"
    assert res_r["neither_gaps"] == ["pay::settle"]
    assert res_r["symbol_states"]["pay::settle"]["bits"] == NEITHER


def test_poka_yoke_prefix_0x10_vs_0x11_collision_rejected_black() -> None:
    """FMEA-TF-07 [MEDIUM (M)]: Substituting 0x11 hunk digest for 0x10 source -> BLACK."""
    raw_code = "def auth():\n    return True\n"
    forged_hunk_digest = domain_sha256_hex(DOMAIN_PATCH_HUNK, raw_code.encode("utf-8"))
    true_source_digest = domain_sha256_hex(DOMAIN_SOURCE_BLOB, raw_code.encode("utf-8"))
    assert forged_hunk_digest != true_source_digest

    manifest = {
        "nodes": [
            {
                "id": "trusted_src",
                "kind": "source",
                "content": raw_code,
                "expected_sha256": forged_hunk_digest,
            },
            {"id": "bin_art", "kind": "artifact", "attested": True},
        ],
        "edges": [{"src": "trusted_src", "dst": "bin_art"}],
        "target_artifacts": ["bin_art"],
        "double_run": {"run1_content": "same", "run2_content": "same"},
    }
    res_r = verify_patch_provenance_cut(manifest, use_rust=True)
    res_p = verify_patch_provenance_cut(manifest, use_rust=False)
    assert res_r == res_p
    assert res_r["verdict"] == "BLACK"
    assert len(res_r["digest_mismatches"]) == 1
    assert res_r["unattested_mincut_capacity"] == 1


def test_poka_yoke_subprocess_shell_false_and_timeout_enforced() -> None:
    """FMEA-TF-08 [MEDIUM (M)]: String shell commands rejected and hung commands time out."""
    with pytest.raises(ValueError, match="shell=False"):
        run_perturbed_double_build("echo pwned; id")  # type: ignore[arg-type]

    with pytest.raises(subprocess.TimeoutExpired):
        run_perturbed_double_build(
            [sys.executable, "-c", "import time; time.sleep(2.0)"],
            timeout=0.15,
        )


def test_poka_yoke_crlf_lf_patch_hunk_idempotent_digest() -> None:
    """FMEA-TF-09 [LOW (L)]: CRLF and LF text hunks hash identically; binary tag bypasses LF."""
    hunk_lf = "@@ -1,2 +1,2 @@\n-old = 1\n+new = 2\n"
    hunk_crlf = "@@ -1,2 +1,2 @@\r\n-old = 1\r\n+new = 2\r\n"
    canon_lf = canonicalize_hunk_text(hunk_lf)
    canon_crlf = canonicalize_hunk_text(hunk_crlf)
    assert canon_lf == canon_crlf
    expected_sha = domain_sha256_hex(DOMAIN_PATCH_HUNK, canon_lf)

    m_crlf = {
        "nodes": [
            {
                "id": "hunk_win",
                "kind": "patch_hunk",
                "content": hunk_crlf,
                "expected_sha256": expected_sha,
            },
            {
                "id": "bin_blob",
                "kind": "source",
                "is_binary": True,
                "content_hex": "0d0a00ff",
                "expected_sha256": domain_sha256_hex(DOMAIN_SOURCE_BLOB, bytes.fromhex("0d0a00ff")),
            },
            {"id": "art", "kind": "artifact", "attested": True},
        ],
        "edges": [{"src": "hunk_win", "dst": "art"}, {"src": "bin_blob", "dst": "art"}],
        "target_artifacts": ["art"],
        "double_run": {"run1_content": "ok", "run2_content": "ok"},
    }
    res_r = verify_patch_provenance_cut(m_crlf, use_rust=True)
    res_p = verify_patch_provenance_cut(m_crlf, use_rust=False)
    assert res_r == res_p
    assert res_r["verdict"] == "WHITE"
