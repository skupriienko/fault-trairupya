# Security Policy

## Reporting a Vulnerability

Do not open public issues for security vulnerabilities.
Report vulnerabilities privately through GitHub Security Advisories for this repository.

## Security Guarantees

- Zero third-party Python runtime dependencies (`dependencies = []`).
- Pure Safe Rust (`#![forbid(unsafe_code)]`) worker crate with zero external crates.
- Fail-closed Unicode BiDi (`U+202A..U+202E`, `U+2066..U+2069`) and NUL byte rejection prior to JSON or hunk parsing.
- Domain-separated 1-byte prefix (`0x10..0x13`) plus 8-byte big-endian length framing prior to SHA-256 hashing, verified via constant-time digest comparison (`hmac.compare_digest`).
- Bounded 4 MiB (`4,194,304` bytes) payload and stdin guard across CLI, Rust worker, and Stdio MCP server, plus `<= 8,000` character MCP wire bounds.
- Strict `shell=False`, `stdin=DEVNULL`, scrubbed environment envelopes, and explicit timeouts on all subprocess boundaries.
