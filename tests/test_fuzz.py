"""Tier-4 deterministic SplitMix64 fuzzing, BiDi/NUL sanitizers, 4 MiB & 8k wire bounds."""

from __future__ import annotations

import json

import pytest

from fault_trairupya.build_provenance import verify_patch_provenance_cut
from fault_trairupya.contracts import (
    MAX_STDIN_BYTES,
    MAX_WIRE_CHARS,
    sanitize_payload_fail_closed,
    sanitize_text_fail_closed,
)
from fault_trairupya.mcp_server import handle_jsonrpc_message
from fault_trairupya.rust_bridge import call_rust_worker
from fault_trairupya.trairupya_fault import prove_fault_localization


def _splitmix64(state: int) -> tuple[int, int]:
    state = (state + 0x9E3779B97F4A7C15) & 0xFFFFFFFFFFFFFFFF
    z = state
    z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & 0xFFFFFFFFFFFFFFFF
    z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & 0xFFFFFFFFFFFFFFFF
    return state, z ^ (z >> 31)


def test_fuzz_splitmix64_multiword_u64_traces_rust_python_parity() -> None:
    """Exercise >64 predicates and >64 passing traces across multiple u64 bitpack words."""
    rng = 0xCAFEBABE12345678
    for _ in range(12):
        rng, r_p = _splitmix64(rng)
        rng, r_v = _splitmix64(rng)
        n_preds = 65 + int(r_p % 16)
        n_vip = 66 + int(r_v % 10)
        paksa_bits: list[int] = []
        sap_bits: list[int] = []
        for _ in range(n_preds):
            rng, b1 = _splitmix64(rng)
            rng, b2 = _splitmix64(rng)
            paksa_bits.append(int(b1 & 1))
            sap_bits.append(int(b2 & 1))
        vip_traces = []
        for j in range(n_vip):
            row: list[int] = []
            for _ in range(n_preds):
                rng, bv = _splitmix64(rng)
                row.append(int(bv & 1))
            vip_traces.append({"id": f"vp_{j:03d}", "bits": row})
        corpus = {
            "predicates": [f"pred_{i:03d}" for i in range(n_preds)],
            "instrumented": [1] * n_preds,
            "paksa_trace": {"id": "t_crash", "bits": paksa_bits},
            "sapaksa_traces": [{"id": "t_repro", "bits": sap_bits}],
            "vipaksa_traces": vip_traces,
        }
        assert prove_fault_localization(corpus, use_rust=True) == prove_fault_localization(
            corpus, use_rust=False
        )


def test_fuzz_splitmix64_cyclic_provenance_graphs_parity() -> None:
    rng = 0x13579BDF2468ACE0
    for _ in range(18):
        rng, v_raw = _splitmix64(rng)
        n = 4 + int(v_raw % 6)
        nodes = [{"id": "v0", "kind": "ambient"}]
        for i in range(1, n - 1):
            nodes.append({"id": f"v{i}", "kind": "toolchain", "attested": True})
        nodes.append({"id": f"v{n - 1}", "kind": "artifact", "attested": True})
        edges = []
        for _ in range(n * 2):
            rng, s_raw = _splitmix64(rng)
            rng, d_raw = _splitmix64(rng)
            u, v = int(s_raw % n), int(d_raw % n)
            if u != v:
                edges.append({"src": f"v{u}", "dst": f"v{v}", "capacity": 1})
        manifest = {
            "nodes": nodes,
            "edges": edges,
            "target_artifacts": [f"v{n - 1}"],
            "double_run": {"run1_content": "ok", "run2_content": "ok"},
        }
        assert verify_patch_provenance_cut(manifest, use_rust=True) == verify_patch_provenance_cut(
            manifest, use_rust=False
        )


def test_fuzz_bidi_and_nul_fail_closed_across_surfaces() -> None:
    poisoned_samples = [
        "pred\x00nul",
        "pred\u202eoverride",
        "pred\u2066isolate",
    ]
    for bad in poisoned_samples:
        with pytest.raises(ValueError, match="REJECTED_BIDI_OR_NUL"):
            sanitize_text_fail_closed(bad)
        with pytest.raises(ValueError, match="REJECTED_BIDI_OR_NUL"):
            call_rust_worker({"cmd": "ping", "note": bad})
        with pytest.raises(ValueError, match="REJECTED_BIDI_OR_NUL"):
            handle_jsonrpc_message(f'{{"jsonrpc":"2.0","id":1,"method":"{bad}"}}')


def test_fuzz_oversized_4mib_payload_rejected_fail_closed() -> None:
    huge_str = "x" * (MAX_STDIN_BYTES + 1)
    with pytest.raises(ValueError, match="4 MiB"):
        sanitize_text_fail_closed(huge_str)
    with pytest.raises(ValueError, match="4 MiB"):
        sanitize_payload_fail_closed({"blob": huge_str})
    with pytest.raises(ValueError, match="PAYLOAD_TOO_LARGE"):
        call_rust_worker({"cmd": "ping", "blob": "y" * MAX_STDIN_BYTES})


def test_fuzz_mcp_wire_response_bounded_under_8000_chars() -> None:
    n_preds = 120
    corpus = {
        "predicates": [
            f"module_{i:03d}::very_long_predicate_symbol_name_{i:03d}" for i in range(n_preds)
        ],
        "instrumented": [1] * n_preds,
        "paksa_trace": {"id": "t_crash", "bits": [1] * n_preds},
        "sapaksa_traces": [{"id": "t_fail_2", "bits": [1] * n_preds}],
        "vipaksa_traces": [{"id": "t_pass_1", "bits": [0] * n_preds}],
    }
    req = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {"name": "fault_trairupya_prove_sign", "arguments": {"corpus": corpus}},
        }
    )
    resp = handle_jsonrpc_message(req)
    assert resp is not None
    assert len(resp) <= MAX_WIRE_CHARS
    decoded = json.loads(resp)
    inner = json.loads(decoded["result"]["content"][0]["text"])
    assert inner["truncated"] is True
    assert inner["verdict"] == "WHITE"
