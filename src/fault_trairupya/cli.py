"""Command-line interface for fault-trairupya."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from fault_trairupya.belnap_ci import evaluate_bilattice
from fault_trairupya.build_provenance import verify_patch_provenance_cut
from fault_trairupya.contracts import MAX_PAKSA_PREDS, MAX_STDIN_BYTES, sanitize_text_fail_closed
from fault_trairupya.pipeline import certify_patch
from fault_trairupya.report import render_report
from fault_trairupya.rust_bridge import call_rust_worker, find_worker_binary
from fault_trairupya.trairupya_fault import (
    prove_fault_localization,
    synthesize_conjunctive_signs,
)


def _read_bounded_json(path_str: str) -> dict[str, Any]:
    if path_str == "-":
        raw_bytes = sys.stdin.buffer.read(MAX_STDIN_BYTES + 1)
        if len(raw_bytes) > MAX_STDIN_BYTES:
            raise ValueError(f"stdin exceeds {MAX_STDIN_BYTES} bytes")
        text = sanitize_text_fail_closed(raw_bytes.decode("utf-8"), label="stdin")
    else:
        path = Path(path_str)
        if path.stat().st_size > MAX_STDIN_BYTES:
            raise ValueError(f"{path} exceeds {MAX_STDIN_BYTES} bytes")
        text = sanitize_text_fail_closed(path.read_text(encoding="utf-8"), label=str(path))
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("expected JSON object")
    return data


def _add_common_flags(sub_parser: argparse.ArgumentParser) -> None:
    sub_parser.add_argument("--json", action="store_true", dest="as_json")
    sub_parser.add_argument("--no-rust", action="store_true")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="fault-trairupya",
        description=(
            "Deductive debugging & CI prover: Dharmakirti Trairupya fault localization, "
            "Belnap-Dunn 4-valued flaky-CI bilattice, and AI-patch provenance cut verifier."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_prove = sub.add_parser(
        "prove-fault", help="Prove Trairupya necessary-sign fault localization."
    )
    p_prove.add_argument("input_json", help="Path to trace corpus JSON or '-' for stdin.")
    p_prove.add_argument("--candidate", action="append", default=None, dest="candidates")
    _add_common_flags(p_prove)

    p_synth = sub.add_parser("synth-conjunction", help="Synthesize size-<=2 conjunctive signs.")
    p_synth.add_argument("input_json", help="Path to trace corpus JSON or '-' for stdin.")
    p_synth.add_argument("--max-paksa-preds", type=int, default=MAX_PAKSA_PREDS)
    _add_common_flags(p_synth)

    p_bel = sub.add_parser("evaluate-bilattice", help="Evaluate Belnap-Dunn 4-valued CI bilattice.")
    p_bel.add_argument("input_json", help="Path to sensor observation JSON or '-' for stdin.")
    _add_common_flags(p_bel)

    p_cut = sub.add_parser(
        "verify-patch-cut", help="Verify patch provenance DAG and double-run cut."
    )
    p_cut.add_argument("input_json", help="Path to provenance manifest JSON or '-' for stdin.")
    _add_common_flags(p_cut)

    p_cert = sub.add_parser(
        "certify-patch", help="Run unified 3-stage deductive patch certification."
    )
    p_cert.add_argument("input_json", help="Path to unified bundle JSON or '-' for stdin.")
    _add_common_flags(p_cert)

    p_rep = sub.add_parser("render-report", help="Render monochrome ASCII, SVG, or HTML report.")
    p_rep.add_argument("input_json", help="Path to certificate JSON or '-' for stdin.")
    p_rep.add_argument("--format", choices=("ascii", "svg", "html"), default="ascii", dest="fmt")
    _add_common_flags(p_rep)

    p_doc = sub.add_parser("doctor", help="Check Python and Pure Safe Rust worker health.")
    _add_common_flags(p_doc)
    return parser


def run_doctor(*, use_rust: bool = True) -> dict[str, Any]:
    """Return runtime and Pure Safe Rust worker health status."""
    worker = find_worker_binary()
    ping = call_rust_worker({"cmd": "ping"}) if (use_rust and worker is not None) else None
    ver = sys.version_info
    return {
        "mode": "rust" if (use_rust and ping and ping.get("ok")) else "python-fallback",
        "ok": True,
        "python_version": f"{ver.major}.{ver.minor}.{ver.micro}",
        "rust_worker_healthy": bool(ping and ping.get("ok")),
        "rust_worker_path": str(worker) if worker else None,
        "verdict": "WHITE",
    }


def _dispatch(args: argparse.Namespace) -> tuple[dict[str, Any], str | None]:
    use_rust = not bool(getattr(args, "no_rust", False))
    cmd = str(args.command)
    if cmd == "doctor":
        return run_doctor(use_rust=use_rust), None
    data = _read_bounded_json(str(args.input_json))
    if cmd == "render-report":
        rendered = render_report(data, fmt=str(args.fmt))
        payload = {
            "format": str(args.fmt),
            "ok": True,
            "rendered": rendered,
            "verdict": str(data.get("verdict", "WHITE")),
        }
        return payload, (None if args.as_json else rendered)
    return _dispatch_prover(cmd, data, args, use_rust), None


def _dispatch_prover(
    cmd: str,
    data: dict[str, Any],
    args: argparse.Namespace,
    use_rust: bool,
) -> dict[str, Any]:
    if cmd == "prove-fault":
        return prove_fault_localization(
            data, candidate_predicates=args.candidates, use_rust=use_rust
        )
    if cmd == "synth-conjunction":
        return synthesize_conjunctive_signs(
            data, max_paksa_preds=int(args.max_paksa_preds), use_rust=use_rust
        )
    if cmd == "evaluate-bilattice":
        return evaluate_bilattice(data, use_rust=use_rust)
    if cmd == "verify-patch-cut":
        return verify_patch_provenance_cut(data, use_rust=use_rust)
    return certify_patch(data, use_rust=use_rust)


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for fault-trairupya."""
    args = _build_parser().parse_args(list(argv) if argv is not None else None)
    try:
        result, raw_text = _dispatch(args)
    except (ValueError, FileNotFoundError, OSError, json.JSONDecodeError) as exc:
        print(json.dumps({"error": str(exc), "ok": False}, sort_keys=True))
        return 2
    if raw_text is not None:
        print(raw_text)
        return 0
    print(json.dumps(result, sort_keys=True))
    if not result.get("ok", True):
        return 1
    if args.command != "render-report" and result.get("verdict") == "BLACK":
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
