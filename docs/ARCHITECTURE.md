# fault-trairupya Architecture

`fault-trairupya` (v0.1.0, Apache-2.0, Python `>=3.10`, zero runtime dependencies) combines a Pure Safe Rust worker (`#![forbid(unsafe_code)]`) with a pure-Python fallback engine. Both backends enforce identical canonical JSON schemas and SHA-256 receipts across every operation.

## System Topology

```text
+-------------------------------------------------------------------------+
|                            Entry Surfaces                               |
|   CLI: fault-trairupya (cli.py)  |  MCP: fault-trairupya-mcp (stdio)    |
|   Decorators: @invariant_contract, @rule_contract (contracts.py)        |
+-------------------------------------------------------------------------+
                                    |
                                    v
+-------------------------------------------------------------------------+
|               Pre-Parse Boundary (contracts.py)                         |
|   MAX_STDIN_BYTES = 4,194,304 (4 MiB) | MAX_WIRE_CHARS = 8,000          |
|   sanitize_text_fail_closed(): rejects Unicode BiDi & NUL bytes         |
+-------------------------------------------------------------------------+
                                    |
       +----------------------------+----------------------------+
       |                            |                            |
       v                            v                            v
+--------------------+   +--------------------+   +--------------------+
| GREEN: Trairupya   |   | BLUE-1: Belnap-CI  |   | BLUE-2: Provenance |
| (trairupya_fault)  |   | (belnap_ci)        |   | (build_provenance) |
| - u64 trace words  |   | - FOUR_2 2-bit ops |   | - 0x10..0x13 frame |
| - Anupalabdhi mask |   | - tree_sha256 pin  |   | - NFC + LF canon   |
| - 4 Hetvabhasas    |   | - 32 syms per u64  |   | - Dinic lex mincut |
| - Size-2 implicant |   | - Explosion-free   |   | - 2x perturbed run |
+--------------------+   +--------------------+   +--------------------+
       |                            |                            |
       +----------------------------+----------------------------+
                                    |
                                    v
+-------------------------------------------------------------------------+
|        Unified Pipeline (pipeline.py) & Renderer (report.py)            |
|   certify_patch(): chains GREEN + BLUE-1 + BLUE-2 -> WHITE / BLACK      |
|   render_report(): monochrome #000000 / #FFFFFF ASCII, SVG, HTML        |
+-------------------------------------------------------------------------+
                                    |
                                    v
+-------------------------------------------------------------------------+
|          Pure Safe Rust Bridge (rust_bridge.py <-> rust/src/)           |
|   fault-trairupya-worker: zero crates, bounded 4 MiB stdio JSON-RPC     |
+-------------------------------------------------------------------------+
```

## Acyclic Module Dependency Rules

The three verification planes remain strictly decoupled:

- `trairupya_fault.py` imports only `contracts` and `rust_bridge`.
- `belnap_ci.py` imports only `contracts` and `rust_bridge`.
- `build_provenance.py` imports only `contracts` and `rust_bridge`.
- `pipeline.py` composes all three planes into `certify_patch`.
- `test_unit.py` parses every AST in `src/fault_trairupya/` to enforce zero circular imports, plane disjointness, and McCabe cyclomatic complexity `CC <= 10`.

## Formal Plane Specifications

### 1. GREEN Anchor: Dharmakirti Trairupya Prover (`trairupya_fault.py`)

Given `P` program predicates, target crash trace `t_paksa`, homologous failing traces `S_sapaksa`, passing traces `V_pass`, and active instrumentation mask `G`:

1. **Paksadharmata**: The candidate sign executes in `t_paksa` (`paksa_hit == 1`).
2. **Sapaksa Corroboration**: The sign executes in at least one corroborating failing trace (`sapaksa_hits >= 1`, giving total failing witnesses `|S_fail| >= 2`).
3. **Strict Vipaksa Exclusion**: Zero passing traces execute the sign (`vipaksa_hits == 0` over non-empty `V_pass`).
4. **Anupalabdhi Guard**: Active instrumentation (`G[p] == 1`) separates perceptible non-observation alibis from opaque uninstrumented code (`G[p] == 0`).

When a candidate violates any criterion, the prover emits `BLACK` with one of four mutually exclusive Hetvabhasa fallacies:

| Hetvabhasa Class | Condition | Witness Emitted |
| :--- | :--- | :--- |
| `ASIDDHA` | `G[p] == 0` or `paksa_hit == 0` | `anupalabdhi_alibi = True` only when `G[p] == 1` |
| `SADHARANA_ANAIKANTIKA` | `paksa_hit == 1`, `sapaksa_hits >= 1`, `vipaksa_hits > 0` | Hamming-nearest passing trace `t_pass*` |
| `VIRUDDHA` | `paksa_hit == 1`, `sapaksa_hits == 0`, `vipaksa_hits > 0` | Hamming-nearest passing trace `t_pass*` |
| `ASADHARANA_ANAIKANTIKA` | `paksa_hit == 1`, `sapaksa_hits == 0`, `vipaksa_hits == 0` | Singleton overfitting warning |

Both Rust and Python pack traces into 64-bit machine words (`u64`) and break Hamming-distance ties by `(hamming_distance, trace_id, trace_index)`.

### 2. BLUE-1: Belnap-Dunn 4-Valued CI Bilattice (`belnap_ci.py`)

Each symbol carries a 2-bit lattice value (`bit0` = positive evidence, `bit1` = negative evidence):

- `NEITHER = 0b00`: skipped, `xfail`, unexecuted, or zero-assertion test.
- `TRUE = 0b01`: verified pass or clean static proof.
- `FALSE = 0b10`: confirmed test failure or static defect.
- `BOTH = 0b11`: conflicting tools or intermittent flaky CI pass plus fail.

Algebraic operators run in constant bitwise time:

- Knowledge join: `knowledge_join(a, b) = a | b`
- Knowledge meet: `knowledge_meet(a, b) = a & b`
- FDE truth negation: `fde_neg(x) = ((x & 1) << 1) | ((x >> 1) & 1)`
- FDE truth conjunction: `truth_and(a, b) = ((a & 1) & (b & 1)) | ((a & 2) | (b & 2))`
- FDE truth disjunction: `truth_or(a, b) = ((a & 1) | (b & 1)) | ((a & 2) & (b & 2))`

`evaluate_bilattice` enforces uniform `tree_sha256` digests across all sensor observations, packs 32 symbols per `u64` word, and emits `WHITE` strictly when every required symbol equals `TRUE` (`0b01`).

### 3. BLUE-2: Patch Provenance and Dinic Min-Cut (`build_provenance.py`)

Every ledger artifact hashes a 9-byte framing header (`1-byte domain prefix || 8-byte big-endian byte length`) ahead of the payload:

- `0x10`: clean base source blob (`DOMAIN_SOURCE_BLOB`)
- `0x11`: canonical NFC + LF patch hunk (`DOMAIN_PATCH_HUNK`)
- `0x12`: hermetic toolchain specification (`DOMAIN_TOOLCHAIN_SPEC`)
- `0x13`: build output artifact (`DOMAIN_BUILD_ARTIFACT`)

`verify_patch_provenance_cut` compares digests in constant time, checks double-run `0x13` equality, and executes Dinic max-flow from all unattested or ambient nodes to target artifacts. When flow exceeds zero, greedy sorted edge deletion extracts the unique lexicographically minimal cut `E_cut*`.

## AIAG-VDA FMEA and Tier-5 Poka-Yoke Matrix

| ID | Failure Mode | Severity / AP | Mitigation | Poka-Yoke Test |
| :--- | :--- | :--- | :--- | :--- |
| `FMEA-TF-01` | Uninstrumented C hook mistaken for Anupalabdhi alibi | `S=9`, `MEDIUM (M)` | Explicit `instrumented` mask fails closed to `ASIDDHA` | `test_poka_yoke_uninstrumented_predicate_blocks_anupalabdhi_alibi` |
| `FMEA-TF-02` | Quadratic `O(P^2)` blowup during 2-literal search | `S=9`, `MEDIUM (M)` | Pre-filter active paksa literals to `MAX_PAKSA_PREDS = 2048` | `test_poka_yoke_max_paksa_preds_cap_halts_quadratic_blowup` |
| `FMEA-TF-03` | Singleton crash overfits environmental noise | `S=7`, `LOW (L)` | Require `sapaksa_hits >= 1` (`|S_fail| >= 2`); emit `ASADHARANA` | `test_poka_yoke_singleton_failure_classified_asadharana_black` |
| `FMEA-TF-04` | Bitwise `~x & 3` maps `BOTH` (`11`) to `NEITHER` (`00`) | `S=9`, `MEDIUM (M)` | De Morgan bit-swap preserves `BOTH` and `NEITHER` fixed points | `test_poka_yoke_fde_negation_preserves_both_and_neither_fixed_points` |
| `FMEA-TF-05` | Stale pre-fix failure mixed with post-fix pass | `S=9`, `MEDIUM (M)` | Enforce uniform `tree_sha256` equality across all sensors | `test_poka_yoke_mismatched_tree_sha256_rejected_black` |
| `FMEA-TF-06` | Skipped or 0-assertion test counted as green | `S=8`, `LOW (L)` | Map skipped, `xfail`, and 0-assertion runs to `NEITHER` (`0b00`) | `test_poka_yoke_skipped_sensor_maps_to_neither_0b00` |
| `FMEA-TF-07` | `0x11` patch hunk substituted for `0x10` base source | `S=9`, `MEDIUM (M)` | 1-byte prefix + 8-byte length frame + constant-time digest check | `test_poka_yoke_prefix_0x10_vs_0x11_collision_rejected_black` |
| `FMEA-TF-08` | Shell injection or hung prompt in double-run check | `S=9`, `MEDIUM (M)` | Enforce argv list, `shell=False`, `stdin=DEVNULL`, and timeout | `test_poka_yoke_subprocess_shell_false_and_timeout_enforced` |
| `FMEA-TF-09` | Cross-OS CRLF vs LF mismatch breaks valid patch hunk | `S=7`, `LOW (L)` | Apply idempotent NFC + LF normalization on text hunks | `test_poka_yoke_crlf_lf_patch_hunk_idempotent_digest` |

## Rust and Python Parity Protocol

1. Python normalizes Unicode text fields to NFC at the entry boundary.
2. Both backends serialize dictionaries with sorted ASCII keys and compact separators (`","`, `":"`).
3. Every response computes `receipt_sha256` over the canonical JSON of all keys except `receipt_sha256`.
4. `test_property.py` and `test_fuzz.py` assert full dictionary equality (`res_rust == res_python`) across Hypothesis and SplitMix64 inputs.
