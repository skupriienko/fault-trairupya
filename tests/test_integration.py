"""Tier-2 integration tests: unified pipeline, CLI 7 subcommands, MCP 7 tools, SCI-R001."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from fault_trairupya.build_provenance import (
    DOMAIN_PATCH_HUNK,
    DOMAIN_SOURCE_BLOB,
    domain_sha256_hex,
    run_perturbed_double_build,
)
from fault_trairupya.cli import main as cli_main
from fault_trairupya.contracts import MAX_WIRE_CHARS
from fault_trairupya.mcp_server import handle_jsonrpc_message, run_self_test
from fault_trairupya.pipeline import certify_patch


def _valid_bundle() -> dict[str, Any]:
    tr = {
        "predicates": ["core.py:L22:div_zero", "util.py:L5:format"],
        "instrumented": [1, 1],
        "paksa_trace": {"id": "t_crash", "bits": [1, 1]},
        "sapaksa_traces": [{"id": "t_repro", "bits": [1, 1]}],
        "vipaksa_traces": [{"id": "t_green", "bits": [0, 1]}],
    }
    bl = {
        "expected_tree_sha256": "cafebabe",
        "required_symbols": ["core::divide", "util::format"],
        "observations": [
            {
                "sensor_id": "pytest",
                "symbol": "core::divide",
                "status": "PASS",
                "tree_sha256": "cafebabe",
            },
            {
                "sensor_id": "ruff",
                "symbol": "util::format",
                "status": "CLEAN",
                "tree_sha256": "cafebabe",
            },
        ],
    }
    s_sha = domain_sha256_hex(DOMAIN_SOURCE_BLOB, b"def divide(a, b): return a / b\n")
    h_sha = domain_sha256_hex(DOMAIN_PATCH_HUNK, b"@@ -1 +1 @@\n+if b == 0: raise ValueError\n")
    pr = {
        "nodes": [
            {
                "id": "src",
                "kind": "source",
                "content": "def divide(a, b): return a / b\n",
                "expected_sha256": s_sha,
            },
            {
                "id": "hunk",
                "kind": "patch_hunk",
                "content": "@@ -1 +1 @@\n+if b == 0: raise ValueError\n",
                "expected_sha256": h_sha,
            },
            {"id": "pkg", "kind": "artifact", "attested": True},
        ],
        "edges": [{"src": "src", "dst": "pkg"}, {"src": "hunk", "dst": "pkg"}],
        "target_artifacts": ["pkg"],
        "double_run": {"run1_content": "wheel_ok", "run2_content": "wheel_ok"},
    }
    return {"trairupya": tr, "belnap": bl, "provenance": pr}


def test_unified_certify_patch_white_and_black_stage_isolation() -> None:
    bundle = _valid_bundle()
    r_white = certify_patch(bundle, use_rust=True)
    p_white = certify_patch(bundle, use_rust=False)
    assert r_white == p_white
    assert r_white["verdict"] == "WHITE"
    assert r_white["failed_stages"] == []

    flaky_bundle = json.loads(json.dumps(bundle))
    flaky_bundle["belnap"]["observations"].append(
        {
            "sensor_id": "pytest_retry",
            "symbol": "core::divide",
            "status": "FAIL",
            "tree_sha256": "cafebabe",
        }
    )
    r_black = certify_patch(flaky_bundle, use_rust=True)
    assert r_black["verdict"] == "BLACK"
    assert r_black["failed_stages"] == ["belnap"]
    assert r_black["stage_verdicts"] == {
        "belnap": "BLACK",
        "provenance": "WHITE",
        "trairupya": "WHITE",
    }


def test_cli_all_seven_subcommands_and_exit_codes(tmp_path: Path, capsys: Any) -> None:
    bundle = _valid_bundle()
    f_tr = tmp_path / "tr.json"
    f_bl = tmp_path / "bl.json"
    f_pr = tmp_path / "pr.json"
    f_bn = tmp_path / "bundle.json"
    f_tr.write_text(json.dumps(bundle["trairupya"]), encoding="utf-8")
    f_bl.write_text(json.dumps(bundle["belnap"]), encoding="utf-8")
    f_pr.write_text(json.dumps(bundle["provenance"]), encoding="utf-8")
    f_bn.write_text(json.dumps(bundle), encoding="utf-8")

    assert cli_main(["prove-fault", str(f_tr), "--json"]) == 0
    out_prove = json.loads(capsys.readouterr().out)
    assert out_prove["verdict"] == "WHITE"

    assert cli_main(["synth-conjunction", str(f_tr), "--no-rust", "--json"]) == 0
    out_synth = json.loads(capsys.readouterr().out)
    assert out_synth["verdict"] == "WHITE"

    assert cli_main(["evaluate-bilattice", str(f_bl), "--json"]) == 0
    out_bel = json.loads(capsys.readouterr().out)
    assert out_bel["verdict"] == "WHITE"

    assert cli_main(["verify-patch-cut", str(f_pr), "--json"]) == 0
    out_cut = json.loads(capsys.readouterr().out)
    assert out_cut["verdict"] == "WHITE"

    assert cli_main(["certify-patch", str(f_bn), "--json"]) == 0
    cert = json.loads(capsys.readouterr().out)
    f_cert = tmp_path / "cert.json"
    f_cert.write_text(json.dumps(cert), encoding="utf-8")

    assert cli_main(["render-report", str(f_cert), "--format", "svg"]) == 0
    svg = capsys.readouterr().out
    assert "<svg" in svg

    assert cli_main(["doctor", "--json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["ok"] is True
    assert doc["rust_worker_healthy"] is True


def test_cli_black_returns_1_and_bad_input_returns_2(tmp_path: Path, capsys: Any) -> None:
    bundle = _valid_bundle()
    f_tr = tmp_path / "tr.json"
    f_tr.write_text(json.dumps(bundle["trairupya"]), encoding="utf-8")
    assert cli_main(["prove-fault", str(f_tr), "--candidate", "util.py:L5:format", "--json"]) == 1
    out_blk = json.loads(capsys.readouterr().out)
    assert out_blk["verdict"] == "BLACK"

    f_bad = tmp_path / "bad.json"
    f_bad.write_text("{not_json", encoding="utf-8")
    assert cli_main(["prove-fault", str(f_bad), "--json"]) == 2
    _ = capsys.readouterr()


def test_perturbed_double_build_catches_env_leak_and_passes_deterministic() -> None:
    det_res = run_perturbed_double_build([sys.executable, "-c", "print('hermetic-artifact-v1')"])
    assert det_res["verdict"] == "WHITE"
    assert det_res["double_run_equal"] is True

    leaky_res = run_perturbed_double_build(
        [sys.executable, "-c", "import os; print(os.environ['TZ'])"]
    )
    assert leaky_res["verdict"] == "BLACK"
    assert leaky_res["double_run_equal"] is False
    assert leaky_res["divergent_digest_pair"] is not None


def test_mcp_server_selftest_and_unknown_tool_error() -> None:
    assert run_self_test() == 0
    err_req = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 99,
            "method": "tools/call",
            "params": {"name": "nonexistent_tool", "arguments": {}},
        }
    )
    resp = handle_jsonrpc_message(err_req)
    assert resp is not None and len(resp) <= MAX_WIRE_CHARS
    parsed = json.loads(resp)
    assert parsed["result"]["isError"] is True


def test_sci_r001_falsification_vipaksa_hit_refutes_tekmerion() -> None:
    """SCI-R001: Any predicate hitting even 1 passing trace must never return WHITE."""
    bundle = _valid_bundle()
    tr = bundle["trairupya"]
    tr["vipaksa_traces"] = [{"id": "t_pass_overlap", "bits": [1, 1]}]
    cert = certify_patch(bundle, use_rust=True)
    assert cert["verdict"] == "BLACK"
    assert "trairupya" in cert["failed_stages"]


def test_sci_r001_falsification_ambient_dependency_refutes_provenance() -> None:
    """SCI-R001: Any directed path from ambient input to target artifact forces BLACK."""
    bundle = _valid_bundle()
    bundle["provenance"]["nodes"].append({"id": "unpinned_curl", "kind": "ambient"})
    bundle["provenance"]["edges"].append({"src": "unpinned_curl", "dst": "pkg", "capacity": 1})
    cert = certify_patch(bundle, use_rust=True)
    assert cert["verdict"] == "BLACK"
    assert "provenance" in cert["failed_stages"]
