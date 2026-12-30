"""Tier-1 unit tests: contracts, acyclic imports, CC<=10, Trairupya, Belnap, Provenance, Report."""

from __future__ import annotations

import ast
import re
from pathlib import Path

from fault_trairupya.belnap_ci import (
    BOTH,
    FALSE,
    NEITHER,
    TRUE,
    evaluate_bilattice,
    quarantine_flaky_symbols,
)
from fault_trairupya.build_provenance import (
    DOMAIN_PATCH_HUNK,
    DOMAIN_SOURCE_BLOB,
    domain_sha256_hex,
    verify_domain_digest_constant_time,
    verify_patch_provenance_cut,
)
from fault_trairupya.contracts import invariant_contract, rule_contract
from fault_trairupya.report import render_report
from fault_trairupya.trairupya_fault import (
    prove_fault_localization,
    synthesize_conjunctive_signs,
)


@rule_contract("WHITE iff sample == ok", domain="unit_test", modality="MUST")
@invariant_contract("len(payload) <= 4194304")
def _guarded_fn(payload: str) -> str:
    return payload


def _mccabe_cc(node: ast.AST) -> int:
    branches = (ast.If, ast.For, ast.AsyncFor, ast.While, ast.ExceptHandler, ast.IfExp)
    score = 1
    for child in ast.walk(node):
        if isinstance(child, branches):
            score += 1
        elif isinstance(child, ast.BoolOp):
            score += len(child.values) - 1
    return score


def test_contract_decorators_attach_metadata() -> None:
    assert _guarded_fn("ok") == "ok"
    rc = _guarded_fn._rule_contract  # type: ignore[attr-defined]
    ic = _guarded_fn._invariant_contracts  # type: ignore[attr-defined]
    assert rc["domain"] == "unit_test"
    assert rc["modality"] == "MUST"
    assert ic == ["len(payload) <= 4194304"]


def test_acyclic_imports_plane_disjointness_and_cc_le_10() -> None:
    pkg_dir = Path(__file__).resolve().parents[1] / "src" / "fault_trairupya"
    graph: dict[str, set[str]] = {}
    for py_file in sorted(pkg_dir.glob("*.py")):
        mod = f"fault_trairupya.{py_file.stem}"
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        deps: set[str] = set()
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.ImportFrom)
                and node.module
                and node.module.startswith("fault_trairupya.")
            ):
                deps.add(node.module)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                cc = _mccabe_cc(node)
                assert cc <= 10, f"{py_file.name}:{node.name} has CC={cc} > 10"
        graph[mod] = deps

    planes = (
        "fault_trairupya.trairupya_fault",
        "fault_trairupya.belnap_ci",
        "fault_trairupya.build_provenance",
    )
    for p1 in planes:
        for p2 in planes:
            if p1 != p2:
                assert p2 not in graph[p1], f"{p1} must not import {p2}"

    visiting: set[str] = set()
    visited: set[str] = set()

    def dfs(u: str) -> None:
        if u == "fault_trairupya.__init__":
            return
        assert u not in visiting, f"Cycle detected at {u}"
        if u in visited:
            return
        visiting.add(u)
        for v in graph.get(u, set()):
            dfs(v)
        visiting.remove(u)
        visited.add(u)

    for m in graph:
        dfs(m)


def test_trairupya_tekmerion_and_all_four_hetvabhasa_fallacies() -> None:
    corpus = {
        "predicates": ["p_tek", "p_sadharana", "p_viruddha", "p_asadharana", "p_absent"],
        "instrumented": [1, 1, 1, 1, 1],
        "paksa_trace": {"id": "t_crash", "bits": [1, 1, 1, 1, 0]},
        "sapaksa_traces": [{"id": "t_fail_2", "bits": [1, 1, 0, 0, 0]}],
        "vipaksa_traces": [
            {"id": "t_pass_far", "bits": [0, 1, 1, 0, 1]},
            {"id": "t_pass_near", "bits": [0, 1, 1, 0, 0]},
        ],
    }
    res_r = prove_fault_localization(corpus, use_rust=True)
    res_p = prove_fault_localization(corpus, use_rust=False)
    assert res_r == res_p
    assert res_r["verdict"] == "WHITE"
    assert res_r["tekmerion_predicates"] == ["p_tek"]
    assert res_r["anupalabdhi_alibis"] == ["p_absent"]

    by_name = {e["predicate"]: e for e in res_r["evaluations"]}
    assert by_name["p_tek"]["verdict"] == "WHITE"
    assert by_name["p_tek"]["hetvabhasa"] is None
    assert by_name["p_sadharana"]["hetvabhasa"] == "SADHARANA_ANAIKANTIKA"
    assert by_name["p_sadharana"]["counterexample_trace"] == "t_pass_near"
    assert by_name["p_sadharana"]["hamming_distance"] == 2
    assert by_name["p_viruddha"]["hetvabhasa"] == "VIRUDDHA"
    assert by_name["p_viruddha"]["counterexample_trace"] == "t_pass_near"
    assert by_name["p_asadharana"]["hetvabhasa"] == "ASADHARANA_ANAIKANTIKA"
    assert by_name["p_absent"]["hetvabhasa"] == "ASIDDHA"
    assert by_name["p_absent"]["anupalabdhi_alibi"] is True


def test_trairupya_candidate_hypothesis_refutation() -> None:
    corpus = {
        "predicates": ["p_root", "p_bystander"],
        "instrumented": [1, 1],
        "paksa_trace": {"id": "t_crash", "bits": [1, 1]},
        "sapaksa_traces": [{"id": "t_fail_2", "bits": [1, 1]}],
        "vipaksa_traces": [{"id": "t_pass_1", "bits": [0, 1]}],
    }
    bad = prove_fault_localization(corpus, candidate_predicates=["p_bystander"], use_rust=True)
    assert bad["verdict"] == "BLACK"
    assert bad["primary_hetvabhasa"] == "SADHARANA_ANAIKANTIKA"
    assert bad["primary_counterexample"] == "t_pass_1"


def test_conjunctive_prime_implicant_excludes_redundant_supersets() -> None:
    corpus = {
        "predicates": ["p_single_tek", "p_cond_a", "p_cond_b"],
        "instrumented": [1, 1, 1],
        "paksa_trace": {"id": "t_crash", "bits": [1, 1, 1]},
        "sapaksa_traces": [{"id": "t_fail_2", "bits": [1, 1, 1]}],
        "vipaksa_traces": [
            {"id": "t_pass_1", "bits": [0, 1, 0]},
            {"id": "t_pass_2", "bits": [0, 0, 1]},
        ],
    }
    res_r = synthesize_conjunctive_signs(corpus, use_rust=True)
    res_p = synthesize_conjunctive_signs(corpus, use_rust=False)
    assert res_r == res_p
    assert res_r["verdict"] == "WHITE"
    assert res_r["single_tekmeria"] == ["p_single_tek"]
    assert res_r["conjunctive_tekmeria"] == [
        {"predicates": ["p_cond_a", "p_cond_b"], "sapaksa_hits": 1, "vipaksa_hits": 0}
    ]


def test_belnap_three_bucket_diagnostics_and_quarantine() -> None:
    bundle = {
        "expected_tree_sha256": "11223344",
        "required_symbols": ["m::clean", "m::flaky", "m::dark", "m::broken"],
        "observations": [
            {
                "sensor_id": "pytest_1",
                "symbol": "m::clean",
                "status": "PASS",
                "tree_sha256": "11223344",
            },
            {
                "sensor_id": "pytest_2",
                "symbol": "m::flaky",
                "status": "PASS",
                "tree_sha256": "11223344",
            },
            {
                "sensor_id": "mypy",
                "symbol": "m::flaky",
                "status": "FAIL",
                "tree_sha256": "11223344",
            },
            {
                "sensor_id": "pytest_1",
                "symbol": "m::broken",
                "status": "ERROR",
                "tree_sha256": "11223344",
            },
        ],
    }
    res_r = evaluate_bilattice(bundle, use_rust=True)
    res_p = evaluate_bilattice(bundle, use_rust=False)
    assert res_r == res_p
    assert res_r["verdict"] == "BLACK"
    assert res_r["symbol_states"]["m::clean"]["bits"] == TRUE
    assert res_r["symbol_states"]["m::flaky"]["bits"] == BOTH
    assert res_r["symbol_states"]["m::dark"]["bits"] == NEITHER
    assert res_r["symbol_states"]["m::broken"]["bits"] == FALSE
    assert res_r["both_conflicts"] == [
        {"sensor_neg": "mypy", "sensor_pos": "pytest_2", "symbol": "m::flaky"}
    ]
    assert res_r["neither_gaps"] == ["m::dark"]
    assert res_r["false_defects"] == [{"sensors": ["pytest_1"], "symbol": "m::broken"}]

    quar = quarantine_flaky_symbols(bundle, use_rust=True)
    assert quar["clean_true_symbols"] == ["m::clean"]
    assert quar["quarantined_symbols"] == ["m::flaky"]
    assert quar["explosion_leaks"] == 0


def test_domain_sha256_constant_time_check() -> None:
    payload = b"def fix():\n    return 42\n"
    d_src = domain_sha256_hex(DOMAIN_SOURCE_BLOB, payload)
    d_hnk = domain_sha256_hex(DOMAIN_PATCH_HUNK, payload)
    assert d_src != d_hnk
    assert verify_domain_digest_constant_time(DOMAIN_SOURCE_BLOB, payload, d_src) is True
    assert verify_domain_digest_constant_time(DOMAIN_SOURCE_BLOB, payload, d_hnk) is False


def test_provenance_lexicographic_mincut_and_double_run_divergence() -> None:
    manifest = {
        "nodes": [
            {"id": "ambient_net", "kind": "ambient"},
            {"id": "step_z", "kind": "toolchain", "attested": True},
            {"id": "step_a", "kind": "toolchain", "attested": True},
            {"id": "wheel_out", "kind": "artifact", "attested": True},
        ],
        "edges": [
            {"src": "ambient_net", "dst": "step_z", "capacity": 1},
            {"src": "step_z", "dst": "wheel_out", "capacity": 1},
            {"src": "ambient_net", "dst": "step_a", "capacity": 1},
            {"src": "step_a", "dst": "wheel_out", "capacity": 1},
        ],
        "target_artifacts": ["wheel_out"],
        "double_run": {"run1_content": "build_ts=100", "run2_content": "build_ts=101"},
    }
    res_r = verify_patch_provenance_cut(manifest, use_rust=True)
    res_p = verify_patch_provenance_cut(manifest, use_rust=False)
    assert res_r == res_p
    assert res_r["verdict"] == "BLACK"
    assert res_r["double_run_equal"] is False
    assert res_r["divergent_digest_pair"] is not None
    assert res_r["unattested_mincut_capacity"] == 2
    assert res_r["min_unattested_cut_edges"] == [
        {"capacity": 1, "dst": "step_a", "src": "ambient_net"},
        {"capacity": 1, "dst": "step_z", "src": "ambient_net"},
    ]


def test_provenance_clean_white_certificate() -> None:
    src_sha = domain_sha256_hex(DOMAIN_SOURCE_BLOB, b"x = 1\n")
    hunk_sha = domain_sha256_hex(DOMAIN_PATCH_HUNK, b"@@ -1 +1 @@\n-x = 0\n+x = 1\n")
    manifest = {
        "nodes": [
            {"id": "base_src", "kind": "source", "content": "x = 1\n", "expected_sha256": src_sha},
            {
                "id": "ai_hunk",
                "kind": "patch_hunk",
                "content": "@@ -1 +1 @@\n-x = 0\n+x = 1\n",
                "expected_sha256": hunk_sha,
            },
            {"id": "out_bin", "kind": "artifact", "attested": True},
        ],
        "edges": [{"src": "base_src", "dst": "out_bin"}, {"src": "ai_hunk", "dst": "out_bin"}],
        "target_artifacts": ["out_bin"],
        "double_run": {"run1_content": "artifact_v1", "run2_content": "artifact_v1"},
    }
    res_r = verify_patch_provenance_cut(manifest, use_rust=True)
    res_p = verify_patch_provenance_cut(manifest, use_rust=False)
    assert res_r == res_p
    assert res_r["verdict"] == "WHITE"
    assert res_r["unattested_mincut_capacity"] == 0
    assert res_r["min_unattested_cut_edges"] == []


def test_monochrome_report_strictly_black_and_white_colors() -> None:
    sample = {
        "ok": True,
        "receipt_sha256": "0" * 64,
        "verdict": "BLACK",
        "primary_hetvabhasa": "SADHARANA_ANAIKANTIKA",
        "primary_counterexample": "t_pass_1",
        "tekmerion_predicates": [],
    }
    ascii_rep = render_report(sample, fmt="ascii")
    svg_rep = render_report(sample, fmt="svg")
    html_rep = render_report(sample, fmt="html")
    assert "[BLACK]" in ascii_rep
    assert render_report(sample, fmt="ascii") == ascii_rep
    hex_colors = {c.upper() for c in re.findall(r"#[0-9a-fA-F]{6}", svg_rep + html_rep)}
    assert hex_colors <= {"#000000", "#FFFFFF"}
