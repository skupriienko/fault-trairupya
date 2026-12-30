# Contributing

Thank you for contributing to `fault-trairupya`.

## Development Setup

```bash
pip install -e ".[dev]"
cargo build --release --manifest-path rust/Cargo.toml
cargo test --manifest-path rust/Cargo.toml
pytest -W error -q
```

## Engineering Standards

- Keep runtime Python dependencies empty (`dependencies = []` in `pyproject.toml`).
- Keep the Rust crate Pure Safe Rust (`#![forbid(unsafe_code)]`) with zero external crates.
- Preserve 1:1 output and SHA-256 receipt parity between the Rust worker and `--no-rust` Python execution.
- Pass `ruff check src tests`, `mypy --strict src`, `cargo clippy --all-targets -- -D warnings`, and all 5 test tiers (`unit`, `integration`, `property`, `fuzz`, `poka_yoke`).
