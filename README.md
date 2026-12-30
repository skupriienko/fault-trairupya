# fault-trairupya

[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![Rust: Safe](https://img.shields.io/badge/rust-%23!%5Bforbid(unsafe__code)%5D-orange.svg)](https://doc.rust-lang.org/rustc/lints/levels.html)
[![Dependencies: Zero](https://img.shields.io/badge/dependencies-zero-brightgreen.svg)](pyproject.toml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

## About

Zero-dependency Python and Pure Safe Rust deductive debugging & CI prover: Dharmakirti Trairupya necessary-sign fault localization, Belnap-Dunn 4-valued flaky-CI bilattice, and AI-patch double-run provenance cut verifier.

- **Deductive Invariant**: Emits `WHITE` only when trace signs satisfy Dharmakirti's Triple Criterion, CI sensors resolve to pure `TRUE` (`0b01`), and double-run artifacts exhibit zero unattested supply-chain min-cut capacity.
- **Core Modules**:
  - **GREEN** (`fault_trairupya.trairupya_fault`): `u64`-bitpacked Trairupya and Aristotelian Tekmerion fault-localization prover, Anupalabdhi instrumentation guard, four-class Hetvabhasa counterexample emitter, and size-2 conjunctive prime-implicant synthesizer.
  - **BLUE-1** (`fault_trairupya.belnap_ci`): Belnap-Dunn 4-valued (`{T=0b01, F=0b10, Both=0b11, Neither=0b00}`) paraconsistent static-analyzer and flaky-CI sensor bilattice with `tree_sha256` pinning.
  - **BLUE-2** (`fault_trairupya.build_provenance`): Domain-separated (`0x10..0x13`) patch-hunk ledger, perturbed double-run parity runner, and lexicographic Dinic `s-t` minimum-cut verifier.
- **Topics**: `ai-coding`, `automated-debugging`, `ci-cd`, `deterministic`, `fault-localization`, `flaky-tests`, `mcp`, `model-context-protocol`, `paraconsistent-logic`, `python`, `reproducible-builds`, `rust`, `zero-dependency`.

## Why Deductive Debugging Matters

Statistical fault localizers such as Ochiai and Tarantula output floating-point rankings. Coding agents frequently patch high-scoring bystander lines that also execute during passing runs. Retry-on-fail CI plugins hide intermittent race conditions behind green builds, while skipped tests masquerade as clean coverage.

`fault-trairupya` replaces heuristic rankings with three strict binary (`WHITE` / `BLACK`) proofs:

1. **Necessary-Sign Fault Proof**: A candidate predicate proves root-cause necessity only when it executes in the crash trace (`paksa`), repeats in at least one homologous failure (`sapaksa`), and hits zero passing traces (`vipaksa`).
2. **Paraconsistent Sensor Quarantine**: A 2-bit Belnap-Dunn bilattice isolates pass-plus-fail conflicts into `BOTH` (`0b11`) without Boolean explosion and flags unexecuted symbols as `NEITHER` (`0b00`).
3. **Attested Patch Provenance**: Domain-separated SHA-256 framing (`0x10..0x13`) pairs with Dinic minimum-cut analysis to block unattested inputs and non-reproducible double builds.

```text
  [Trace Bitmatrix] -----> [Trairupya Prover] ------+
  [CI Sensor JSON ] -----> [Belnap FOUR_2 Gate] ----+--> [certify_patch] --> WHITE / BLACK
  [Patch DAG + 2x ] -----> [Dinic Provenance Cut] --+
```

## Installation

Install the zero-dependency Python package and build the Pure Safe Rust worker:

```bash
pip install -e .
cargo build --release --manifest-path rust/Cargo.toml
```

Install optional developer tools (`pytest`, `hypothesis`, `ruff`, `mypy`, `bandit`) for verification:

```bash
pip install -e ".[dev]"
```

## Quickstart

### Python API and Contract Decorators

```python
from fault_trairupya import (
    invariant_contract,
    prove_fault_localization,
    rule_contract,
)


@invariant_contract("trace_bytes <= 4194304")
@rule_contract("WHITE iff vipaksa_hits == 0 and sapaksa_hits >= 1")
def check_crash(corpus: dict) -> dict:
    return prove_fault_localization(corpus)
```

### Command-Line Interface (`fault-trairupya`)

```bash
# Prove Trairupya necessary-sign fault localization over a trace corpus
fault-trairupya prove-fault corpus.json --json

# Test a specific AI-proposed root-cause hypothesis and emit passing counterexamples
fault-trairupya prove-fault corpus.json --candidate auth.py:L42:null_guard --json

# Synthesize minimal 2-literal conjunctive prime implicants
fault-trairupya synth-conjunction corpus.json --max-paksa-preds 2048 --json

# Evaluate Belnap-Dunn 4-valued CI and static-analyzer observations
fault-trairupya evaluate-bilattice sensors.json --json

# Verify 0x10..0x13 patch provenance and zero unattested Dinic min-cut
fault-trairupya verify-patch-cut provenance.json --json

# Execute the unified 3-stage patch certification gate
fault-trairupya certify-patch bundle.json --json

# Render a monochrome (#000000/#FFFFFF) SVG triage certificate
fault-trairupya render-report cert.json --format svg

# Check Python runtime and Pure Safe Rust worker health
fault-trairupya doctor --json

# Run the 7-tool Stdio MCP server self-test
fault-trairupya-mcp --self-test
```

Every subcommand accepts `--no-rust` to force the pure-Python engine with identical JSON output and SHA-256 receipts.

## CLI and Stdio MCP Reference

### CLI Subcommands

| Subcommand | Input | Primary Output |
| :--- | :--- | :--- |
| `prove-fault` | Trace bitmatrix JSON | `tekmerion_predicates`, `anupalabdhi_alibis`, Hetvabhasa class, nearest `t_pass*` |
| `synth-conjunction` | Trace bitmatrix JSON | Minimal size-`<=2` conjunctive prime implicants within `MAX_PAKSA_PREDS` |
| `evaluate-bilattice` | Sensor bundle JSON | `FOUR_2` states, `both_conflicts`, `neither_gaps`, `false_defects` |
| `verify-patch-cut` | Provenance DAG JSON | `0x10..0x13` digests, double-run parity, lexicographic Dinic `E_cut*` |
| `certify-patch` | 3-stage bundle JSON | Unified `WHITE` / `BLACK` verdict, `failed_stages`, stage SHA-256 receipts |
| `render-report` | Certificate JSON | Monochrome `#000000` / `#FFFFFF` ASCII, SVG, or HTML triage report |
| `doctor` | None | Python version, worker binary path, stdio ping health |

### Stdio MCP Tools (`fault-trairupya-mcp`)

| MCP Tool Name | Responsibility |
| :--- | :--- |
| `fault_trairupya_prove_sign` | Prove single or candidate fault signs and emit passing counterexample traces |
| `fault_trairupya_synth_conjunction` | Synthesize bounded 2-literal conjunctive Trairupya prime implicants |
| `fault_trairupya_evaluate_bilattice` | Aggregate multi-sensor CI reports in the Belnap-Dunn 4-valued bilattice |
| `fault_trairupya_quarantine_flaky` | Quarantine `BOTH` (`0b11`) flaky conflicts and `NEITHER` (`0b00`) gaps without explosion |
| `fault_trairupya_verify_patch_cut` | Verify domain-separated patch provenance and unattested supply-chain cuts |
| `fault_trairupya_certify_patch_pipeline` | Run the complete 3-stage patch certification pipeline |
| `fault_trairupya_doctor` | Report Python and Pure Safe Rust worker health |

## Competitive Comparison

| Capability | `fault-trairupya` | SBFL (`Ochiai` / `GZoltar`) | CI Retry Plugins (`pytest-rerunfailures`) | Build Attestors (`in-toto` / `Sigstore`) |
| :--- | :--- | :--- | :--- | :--- |
| Zero-vipaksa deductive fault proof | Built-in (`trairupya_fault`) | Heuristic float scores | None | None |
| Constructive passing counterexample `t_pass*` | Hamming-nearest witness | None | None | None |
| 4-valued `BOTH` vs `NEITHER` algebra | Built-in (`belnap_ci`) | None | Masks `BOTH` via retries | None |
| Domain-separated hunk + Dinic cut | Built-in (`build_provenance`) | None | None | Cloud PKI / external signing |
| Zero runtime Python deps + Safe Rust | Yes (`#![forbid(unsafe_code)]`) | Java / Python deps | Python plugin | External daemons and deps |
| Built-in Stdio MCP server | Yes (`fault-trairupya-mcp`) | None | None | None |

## When NOT to Use `fault-trairupya`

- **No passing test traces exist**: Trairupya requires at least one passing `vipaksa` trace and one corroborating `sapaksa` failure to prove necessity.
- **Three-way or wider Heisenbugs**: Conjunctive synthesis caps arity at two literals (`k <= 2`) to guarantee sub-second worst-case execution time.
- **Hardware HSM key custody**: `build_provenance` verifies offline domain-separated digests and DAG cuts; pair it with Sigstore or hardware tokens for external PKI signing.
- **Whole-binary ELF relocation checks**: `build_provenance` audits patch hunks, double-run parity, and dependency cuts rather than unpacking distro archives.

## Documentation and Verification

- [Architecture](docs/ARCHITECTURE.md) - module topology, formal invariants, Rust/Python parity rules, and AIAG-VDA FMEA mitigations.
- [Competitive Research](docs/COMPETITIVE_RESEARCH.md) - academic lineage, tool comparison matrix, threat model, and adoption notes.

Run the 5-tier verification suite locally:

```bash
pytest -W error -q
```

## License

Apache-2.0
