"""Stdio JSON-RPC 2.0 Model Context Protocol (MCP) server for fault-trairupya."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Callable, Sequence
from typing import Any

from fault_trairupya.belnap_ci import evaluate_bilattice, quarantine_flaky_symbols
from fault_trairupya.build_provenance import domain_sha256_hex, verify_patch_provenance_cut
from fault_trairupya.cli import run_doctor
from fault_trairupya.contracts import (
    MAX_PAKSA_PREDS,
    MAX_STDIN_BYTES,
    MAX_WIRE_CHARS,
    sanitize_text_fail_closed,
)
from fault_trairupya.pipeline import certify_patch
from fault_trairupya.trairupya_fault import (
    prove_fault_localization,
    synthesize_conjunctive_signs,
)

TOOLS: list[dict[str, Any]] = [
    {
        "name": "fault_trairupya_prove_sign",
        "description": "Prove Dharmakirti Trairupya necessary-sign fault localization over traces.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "corpus": {"type": "object"},
                "candidate_predicates": {"type": "array", "items": {"type": "string"}},
                "use_rust": {"type": "boolean"},
            },
            "required": ["corpus"],
        },
    },
    {
        "name": "fault_trairupya_synth_conjunction",
        "description": "Synthesize minimal size-<=2 conjunctive Trairupya prime implicants.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "corpus": {"type": "object"},
                "max_paksa_preds": {"type": "integer"},
                "use_rust": {"type": "boolean"},
            },
            "required": ["corpus"],
        },
    },
    {
        "name": "fault_trairupya_evaluate_bilattice",
        "description": "Evaluate Belnap-Dunn 4-valued ({T, F, Both, Neither}) CI sensor bilattice.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "report_bundle": {"type": "object"},
                "use_rust": {"type": "boolean"},
            },
            "required": ["report_bundle"],
        },
    },
    {
        "name": "fault_trairupya_quarantine_flaky",
        "description": "Quarantine flaky Both=0b11 symbols and Neither=0b00 gaps safely.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "report_bundle": {"type": "object"},
                "use_rust": {"type": "boolean"},
            },
            "required": ["report_bundle"],
        },
    },
    {
        "name": "fault_trairupya_verify_patch_cut",
        "description": "Verify 0x10..0x13 patch provenance, double-run parity, and Dinic min-cut.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "manifest": {"type": "object"},
                "use_rust": {"type": "boolean"},
            },
            "required": ["manifest"],
        },
    },
    {
        "name": "fault_trairupya_certify_patch_pipeline",
        "description": "Run unified Trairupya + Belnap-CI + Provenance Cut patch certification.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "bundle": {"type": "object"},
                "use_rust": {"type": "boolean"},
            },
            "required": ["bundle"],
        },
    },
    {
        "name": "fault_trairupya_doctor",
        "description": "Report Python runtime and Pure Safe Rust worker health.",
        "inputSchema": {
            "type": "object",
            "properties": {"use_rust": {"type": "boolean"}},
        },
    },
]


def _compact_wire_payload(data: dict[str, Any]) -> str:
    encoded = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    if len(encoded) <= MAX_WIRE_CHARS:
        return encoded
    trimmed = {
        "error_code": data.get("error_code"),
        "failed_stages": data.get("failed_stages"),
        "ok": data.get("ok"),
        "primary_hetvabhasa": data.get("primary_hetvabhasa"),
        "receipt_sha256": data.get("receipt_sha256"),
        "truncated": True,
        "verdict": data.get("verdict"),
    }
    return json.dumps(trimmed, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _call_prove_sign(args: dict[str, Any], use_rust: bool) -> dict[str, Any]:
    cands = args.get("candidate_predicates")
    cand_list = list(cands) if isinstance(cands, list) else None
    return prove_fault_localization(
        dict(args["corpus"]), candidate_predicates=cand_list, use_rust=use_rust
    )


def _call_synth_conj(args: dict[str, Any], use_rust: bool) -> dict[str, Any]:
    cap = int(args.get("max_paksa_preds", MAX_PAKSA_PREDS))
    return synthesize_conjunctive_signs(
        dict(args["corpus"]), max_paksa_preds=cap, use_rust=use_rust
    )


def _call_eval_bilattice(args: dict[str, Any], use_rust: bool) -> dict[str, Any]:
    return evaluate_bilattice(dict(args["report_bundle"]), use_rust=use_rust)


def _call_quarantine(args: dict[str, Any], use_rust: bool) -> dict[str, Any]:
    return quarantine_flaky_symbols(dict(args["report_bundle"]), use_rust=use_rust)


def _call_verify_cut(args: dict[str, Any], use_rust: bool) -> dict[str, Any]:
    return verify_patch_provenance_cut(dict(args["manifest"]), use_rust=use_rust)


def _call_certify_pipeline(args: dict[str, Any], use_rust: bool) -> dict[str, Any]:
    return certify_patch(dict(args["bundle"]), use_rust=use_rust)


def _call_doctor(_args: dict[str, Any], use_rust: bool) -> dict[str, Any]:
    return run_doctor(use_rust=use_rust)


_TOOL_HANDLERS: dict[str, Callable[[dict[str, Any], bool], dict[str, Any]]] = {
    "fault_trairupya_prove_sign": _call_prove_sign,
    "fault_trairupya_synth_conjunction": _call_synth_conj,
    "fault_trairupya_evaluate_bilattice": _call_eval_bilattice,
    "fault_trairupya_quarantine_flaky": _call_quarantine,
    "fault_trairupya_verify_patch_cut": _call_verify_cut,
    "fault_trairupya_certify_patch_pipeline": _call_certify_pipeline,
    "fault_trairupya_doctor": _call_doctor,
}


def dispatch_tool(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    """Dispatch a single MCP tool invocation by name."""
    handler = _TOOL_HANDLERS.get(name)
    if handler is None:
        raise ValueError(f"unknown tool: {name}")
    use_rust = bool(arguments.get("use_rust", True))
    return handler(arguments, use_rust)


def handle_jsonrpc_message(raw_line: str) -> str | None:
    """Process one JSON-RPC 2.0 line and return compact serialized response (<= 8,000 chars)."""
    clean = sanitize_text_fail_closed(raw_line, label="mcp_stdin_line")
    msg = json.loads(clean)
    if not isinstance(msg, dict):
        return json.dumps(
            {"error": {"code": -32600, "message": "Invalid Request"}, "id": None, "jsonrpc": "2.0"}
        )
    method = str(msg.get("method", ""))
    if "id" not in msg:
        return None
    req_id = msg["id"]
    return _route_rpc_method(req_id, method, msg.get("params"))


def _route_rpc_method(req_id: Any, method: str, params_raw: Any) -> str:
    params = params_raw if isinstance(params_raw, dict) else {}
    if method == "initialize":
        result: dict[str, Any] = {
            "capabilities": {"tools": {}},
            "protocolVersion": "2024-11-05",
            "serverInfo": {"name": "fault-trairupya-mcp", "version": "0.1.0"},
        }
        return _format_rpc_ok(req_id, result)
    if method == "tools/list":
        return _format_rpc_ok(req_id, {"tools": TOOLS})
    if method == "tools/call":
        return _handle_tools_call(req_id, params)
    if method == "ping":
        return _format_rpc_ok(req_id, {})
    return _format_rpc_err(req_id, -32601, f"Method not found: {method}")


def _handle_tools_call(req_id: Any, params: dict[str, Any]) -> str:
    name = str(params.get("name", ""))
    args = params.get("arguments")
    arg_dict = args if isinstance(args, dict) else {}
    try:
        out = dispatch_tool(name, arg_dict)
        wire = _compact_wire_payload(out)
        return _format_rpc_ok(
            req_id, {"content": [{"text": wire, "type": "text"}], "isError": False}
        )
    except (KeyError, TypeError, ValueError) as exc:
        err_wire = _compact_wire_payload({"error": str(exc), "ok": False})
        return _format_rpc_ok(
            req_id, {"content": [{"text": err_wire, "type": "text"}], "isError": True}
        )


def _format_rpc_ok(req_id: Any, result: dict[str, Any]) -> str:
    resp = json.dumps(
        {"id": req_id, "jsonrpc": "2.0", "result": result},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )
    if len(resp) <= MAX_WIRE_CHARS:
        return resp
    fallback = {
        "id": req_id,
        "jsonrpc": "2.0",
        "result": {
            "content": [{"text": '{"ok":true,"truncated":true}', "type": "text"}],
            "isError": False,
        },
    }
    return json.dumps(fallback, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _format_rpc_err(req_id: Any, code: int, message: str) -> str:
    return json.dumps(
        {"error": {"code": code, "message": message[:256]}, "id": req_id, "jsonrpc": "2.0"},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )


def _build_selftest_fixtures() -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    corpus = {
        "predicates": ["auth.py:L12:null_deref", "log.py:L4:info"],
        "instrumented": [1, 1],
        "paksa_trace": {"id": "t_crash", "bits": [1, 1]},
        "sapaksa_traces": [{"id": "t_fail_2", "bits": [1, 1]}],
        "vipaksa_traces": [{"id": "t_pass_1", "bits": [0, 1]}],
    }
    belnap = {
        "expected_tree_sha256": "a1b2c3d4",
        "required_symbols": ["auth::check"],
        "observations": [
            {
                "sensor_id": "pytest",
                "symbol": "auth::check",
                "status": "PASS",
                "tree_sha256": "a1b2c3d4",
            }
        ],
    }
    src_sha = domain_sha256_hex(0x10, b"def check(): return True\n")
    hunk_sha = domain_sha256_hex(0x11, b"@@ -1 +1 @@\n+assert True\n")
    prov = {
        "nodes": [
            {
                "id": "src",
                "kind": "source",
                "content": "def check(): return True\n",
                "expected_sha256": src_sha,
            },
            {
                "id": "hunk",
                "kind": "patch_hunk",
                "content": "@@ -1 +1 @@\n+assert True\n",
                "expected_sha256": hunk_sha,
            },
            {"id": "art", "kind": "artifact", "attested": True},
        ],
        "edges": [{"src": "src", "dst": "art"}, {"src": "hunk", "dst": "art"}],
        "target_artifacts": ["art"],
        "double_run": {"run1_content": "wheel_bytes_v1", "run2_content": "wheel_bytes_v1"},
    }
    return corpus, belnap, prov


def _verify_selftest_call(idx: int, tool_name: str, args: dict[str, Any]) -> bool:
    req = json.dumps(
        {
            "id": idx,
            "jsonrpc": "2.0",
            "method": "tools/call",
            "params": {"arguments": args, "name": tool_name},
        }
    )
    resp = handle_jsonrpc_message(req)
    if resp is None or len(resp) > MAX_WIRE_CHARS:
        return False
    parsed = json.loads(resp)
    if parsed["result"]["isError"]:
        return False
    inner = json.loads(parsed["result"]["content"][0]["text"])
    return bool(inner.get("ok")) and inner.get("verdict") == "WHITE"


def _verify_handshake_and_list() -> bool:
    init_resp = handle_jsonrpc_message('{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}')
    list_resp = handle_jsonrpc_message('{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}')
    if not init_resp or not list_resp or len(list_resp) > MAX_WIRE_CHARS:
        return False
    listed = json.loads(list_resp)["result"]["tools"]
    return len(listed) == 7


def run_self_test() -> int:
    """Verify initialize, tools/list, and all 7 MCP tools within <= 8,000 char wire limit."""
    corpus, belnap, prov = _build_selftest_fixtures()
    bundle = {"trairupya": corpus, "belnap": belnap, "provenance": prov}
    calls: list[tuple[str, dict[str, Any]]] = [
        ("fault_trairupya_prove_sign", {"corpus": corpus}),
        ("fault_trairupya_synth_conjunction", {"corpus": corpus}),
        ("fault_trairupya_evaluate_bilattice", {"report_bundle": belnap}),
        ("fault_trairupya_quarantine_flaky", {"report_bundle": belnap}),
        ("fault_trairupya_verify_patch_cut", {"manifest": prov}),
        ("fault_trairupya_certify_patch_pipeline", {"bundle": bundle}),
        ("fault_trairupya_doctor", {}),
    ]
    if not _verify_handshake_and_list():
        return 1
    for idx, (tool_name, args) in enumerate(calls, start=3):
        if not _verify_selftest_call(idx, tool_name, args):
            return 1
    print(json.dumps({"ok": True, "self_test": "PASSED", "tools_verified": 7}, sort_keys=True))
    return 0


def serve_stdio() -> int:
    """Run the line-delimited JSON-RPC 2.0 MCP loop on stdin/stdout with 4 MiB guard."""
    while True:
        raw = sys.stdin.buffer.readline(MAX_STDIN_BYTES + 2)
        if not raw:
            return 0
        if len(raw) > MAX_STDIN_BYTES:
            err = _format_rpc_err(None, -32600, "PAYLOAD_TOO_LARGE")
            sys.stdout.write(err + "\n")
            sys.stdout.flush()
            continue
        line = raw.decode("utf-8", errors="strict").strip()
        if not line:
            continue
        try:
            resp = handle_jsonrpc_message(line)
        except (ValueError, json.JSONDecodeError) as exc:
            resp = _format_rpc_err(None, -32700, str(exc))
        if resp is not None:
            sys.stdout.write(resp + "\n")
            sys.stdout.flush()


def main(argv: Sequence[str] | None = None) -> int:
    """Entrypoint for fault-trairupya-mcp."""
    parser = argparse.ArgumentParser(prog="fault-trairupya-mcp")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(list(argv) if argv is not None else None)
    if args.self_test:
        return run_self_test()
    return serve_stdio()


if __name__ == "__main__":
    raise SystemExit(main())
