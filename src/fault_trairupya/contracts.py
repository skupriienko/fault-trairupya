"""Contract decorators, pre-parse sanitizers, and canonical SHA-256 helpers."""

from __future__ import annotations

import functools
import hashlib
import json
from collections.abc import Callable
from typing import Any, TypeVar

MAX_STDIN_BYTES = 4_194_304
MAX_WIRE_CHARS = 8_000
MAX_PAKSA_PREDS = 2_048

F = TypeVar("F", bound=Callable[..., Any])

_BIDI_RANGES = ((0x202A, 0x202E), (0x2066, 0x2069))


def has_bidi_or_nul(text: str) -> bool:
    """Return True if text contains NUL bytes or Unicode BiDi control characters."""
    for ch in text:
        code = ord(ch)
        if code == 0:
            return True
        if any(lo <= code <= hi for lo, hi in _BIDI_RANGES):
            return True
    return False


def sanitize_text_fail_closed(text: str, *, label: str = "input") -> str:
    """Reject >4 MiB payloads, Unicode BiDi controls, and NUL bytes prior to parsing."""
    if len(text.encode("utf-8")) > MAX_STDIN_BYTES:
        raise ValueError(f"{label} exceeds 4 MiB payload limit ({MAX_STDIN_BYTES} bytes)")
    if has_bidi_or_nul(text):
        raise ValueError(f"REJECTED_BIDI_OR_NUL in {label}")
    return text


def canonical_json(obj: Any) -> str:
    """Serialize obj deterministically with sorted keys and compact ASCII separators."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def sanitize_payload_fail_closed(obj: Any, *, label: str = "payload") -> str:
    """Validate an in-memory JSON-serializable object against 4 MiB and BiDi/NUL guards."""
    check_obj_strings_fail_closed(obj, label=label)
    encoded = canonical_json(obj)
    if len(encoded.encode("utf-8")) > MAX_STDIN_BYTES:
        raise ValueError(f"{label} exceeds 4 MiB payload limit ({MAX_STDIN_BYTES} bytes)")
    return encoded


def check_obj_strings_fail_closed(obj: Any, *, label: str = "payload") -> None:
    """Recursively scan strings in obj for raw BiDi control characters or NUL bytes."""
    if isinstance(obj, str):
        if has_bidi_or_nul(obj):
            raise ValueError(f"REJECTED_BIDI_OR_NUL in {label}")
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            check_obj_strings_fail_closed(k, label=label)
            check_obj_strings_fail_closed(v, label=label)
        return
    if isinstance(obj, (list, tuple)):
        for item in obj:
            check_obj_strings_fail_closed(item, label=label)


def sha256_text(text: str) -> str:
    """Return lowercase hexadecimal SHA-256 of UTF-8 text."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def seal_receipt(payload: dict[str, Any]) -> dict[str, Any]:
    """Attach canonical receipt_sha256 computed over all keys except receipt_sha256."""
    core = {k: v for k, v in payload.items() if k != "receipt_sha256"}
    out = dict(core)
    out["receipt_sha256"] = sha256_text(canonical_json(core))
    return out


def invariant_contract(expression: str) -> Callable[[F], F]:
    """Attach an invariant expression and 4 MiB input size guard to a callable."""

    def decorator(func: F) -> F:
        @functools.wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            if args and isinstance(args[0], (dict, list, str)):
                _guard_first_arg(args[0])
            return func(*args, **kwargs)

        existing = list(getattr(func, "_invariant_contracts", []))
        existing.append(expression)
        wrapper._invariant_contracts = existing  # type: ignore[attr-defined]
        return wrapper  # type: ignore[return-value]

    return decorator


def _guard_first_arg(arg: Any) -> None:
    if isinstance(arg, str):
        sanitize_text_fail_closed(arg, label="contract_arg")
    else:
        sanitize_payload_fail_closed(arg, label="contract_arg")


def rule_contract(
    rule: str = "",
    *,
    domain: str = "deductive_debugging",
    modality: str = "MUST",
) -> Callable[[F], F]:
    """Attach a binary WHITE/BLACK deductive rule contract record to a callable."""

    def decorator(func: F) -> F:
        @functools.wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            return func(*args, **kwargs)

        wrapper._rule_contract = {  # type: ignore[attr-defined]
            "rule": rule,
            "domain": domain,
            "modality": modality,
        }
        return wrapper  # type: ignore[return-value]

    return decorator
