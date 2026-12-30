"""Bounded stdio subprocess boundary for the Pure Safe Rust worker binary."""

from __future__ import annotations

import json
import shutil
import subprocess  # nosec B404
from pathlib import Path
from typing import Any

from fault_trairupya.contracts import MAX_STDIN_BYTES, canonical_json, check_obj_strings_fail_closed


def find_worker_binary() -> Path | None:
    """Locate the compiled fault-trairupya-worker binary if available."""
    pkg_dir = Path(__file__).resolve().parent
    candidates = [
        pkg_dir / "_bin" / "fault-trairupya-worker",
        pkg_dir.parent.parent / "rust" / "target" / "release" / "fault-trairupya-worker",
        pkg_dir.parent.parent / "rust" / "target" / "debug" / "fault-trairupya-worker",
    ]
    for path in candidates:
        if path.is_file():
            return path
    which = shutil.which("fault-trairupya-worker")
    return Path(which) if which else None


def call_rust_worker(
    payload: dict[str, Any],
    *,
    timeout: float = 15.0,
) -> dict[str, Any] | None:
    """Invoke the Pure Safe Rust worker over stdio with shell=False and 4 MiB guard."""
    check_obj_strings_fail_closed(payload, label="rust_rpc_payload")
    raw = canonical_json(payload).encode("utf-8")
    if len(raw) > MAX_STDIN_BYTES:
        raise ValueError(f"PAYLOAD_TOO_LARGE: {len(raw)} > {MAX_STDIN_BYTES}")
    worker = find_worker_binary()
    if worker is None:
        return None
    proc = subprocess.run(
        [str(worker)],
        input=raw,
        capture_output=True,
        timeout=timeout,
        check=False,
    )  # nosec B603
    if proc.returncode != 0 or not proc.stdout:
        return None
    decoded = json.loads(proc.stdout.decode("utf-8"))
    if not isinstance(decoded, dict):
        return None
    if not decoded.get("ok"):
        err_msg = str(decoded.get("error", "rust worker error"))
        raise ValueError(err_msg)
    return decoded
