# Competitive Research and Epistemic Lineage

`fault-trairupya` unites three established formal traditions into one offline verification engine for AI-assisted debugging and continuous integration.

## 1. Epistemic and Mathematical Lineage

1. **Dignaga and Dharmakirti (*Hetucakra* and *Nyayabindu*)**: Formalized the Triple Criterion (*Trairupya*) separating valid necessary signs from four classes of pseudo-signs (*Hetvabhasa*: *Asiddha*, *Viruddha*, *Sadharana Anaikantika*, and *Asadharana Anaikantika*), alongside *Anupalabdhi* perceptible non-observation.
2. **Aristotle (*Prior Analytics* II.27)**: Distinguished irrefutable necessary signs (*Tekmerion*) from defeasible probabilistic indicators (*Semeion*).
3. **Nuel Belnap (1977) and J. Michael Dunn (1976)**: Defined First-Degree Entailment (FDE) and the 4-valued bilattice `FOUR_2 = {T, F, Both, Neither}` so computers reason safely over incomplete and contradictory reports without *ex falso quodlibet* explosion.
4. **David A. Wheeler and Ford-Fulkerson / Dinic**: Established diverse double-build parity checks for reproducibility and polynomial max-flow min-cut duality for graph reachability cuts.

## 2. Landscape Analysis

### Spectrum-Based Fault Localization (SBFL)

Tools such as `GZoltar`, `Flacoco`, and Ochiai/Tarantula rankers compute suspiciousness ratios over hit spectra. Because bystander setup and logging blocks execute in both failing and passing tests, SBFL assigns non-zero gray scores to innocent lines. `fault-trairupya` rejects any bystander that touches a passing trace (`SADHARANA_ANAIKANTIKA`) and returns the Hamming-nearest passing trace `t_pass*` as an immediate counterexample.

### Flaky-Test Retry Plugins and Dashboards

Frameworks such as `pytest-rerunfailures`, `flaky`, and cloud retry queues re-execute failing jobs until one attempt passes. That practice collapses `BOTH` (`0b11`) into `TRUE` (`0b01`), shipping latent concurrency bugs. Meanwhile, test runners often report suites with skipped items as green, collapsing `NEITHER` (`0b00`) into `TRUE`. `fault-trairupya` preserves all four states in 2-bit word-packed masks and pins observations to `tree_sha256`.

### Supply-Chain Attestation Frameworks

 Ecosystems such as `in-toto`, `SLSA` generators, and `Sigstore` provide distributed PKI signing and cloud transparency logs. They require external dependencies, network daemons, or container orchestrators. `fault-trairupya` targets local air-gapped pre-merge gates: it hashes `0x10..0x13` framed hunks, runs perturbed local double executions, and computes lexicographic Dinic minimum cuts with zero runtime dependencies.

## 3. Feature Comparison Matrix

| Dimension | `fault-trairupya` | `GZoltar` / `Flacoco` | `Delta Debugging` (`ddmin`) | `pytest-rerunfailures` | `in-toto` |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Primary Verdict Type | Binary `WHITE` / `BLACK` | Float score `[0.0, 1.0]` | Minimized input slice | Pass after `N` retries | Signed link verification |
| Passing Counterexample Witness | Hamming-nearest `t_pass*` | None | None | None | None |
| Singleton Overfitting Guard | `ASADHARANA_ANAIKANTIKA` | None | Re-executes oracle | None | None |
| Uninstrumented Opacity Guard | Explicit `ASIDDHA` mask | Silent 0-hit bias | Black-box runner | None | None |
| Contradictory Sensor Algebra | Belnap `FOUR_2` (`BOTH=0b11`) | None | None | Overwrites failure | None |
| Dead-Zone Skip Detection | `NEITHER` (`0b00`) gate | Partial coverage diff | None | Ignored | None |
| Patch Hunk Domain Framing | `0x10..0x13` + 8B length | None | None | None | File hash manifest |
| Supply-Chain Reachability Cut | Lexicographic Dinic min-cut | None | None | None | Step layout check |
| Runtime Dependencies | `0` Python + `0` Rust crates | JVM / Maven dependencies | Custom test harness | `pytest` plugin | Crypto + protobuf packages |
| Stdio MCP Server | Built-in (7 tools) | None | None | None | None |

## 4. Threat Model Coverage

| Risk Vector | Mitigated? | Mechanism or Companion Tool |
| :--- | :--- | :--- |
| AI agent patches noisy bystander block | Yes | `prove_fault_localization()` rejects `SADHARANA_ANAIKANTIKA` with `t_pass*` |
| AI agent overfits one-off flake crash | Yes | `sapaksa_hits >= 1` rule flags `ASADHARANA_ANAIKANTIKA` |
| Uninstrumented C extension exonerated | Yes | `instrumented[p] == 0` blocks Anupalabdhi alibis |
| Retry plugin masks intermittent failure | Yes | `knowledge_join(TRUE, FALSE) == BOTH` blocks release |
| Stale CI run poisons post-fix commit | Yes | `tree_sha256` pin rejects cross-commit sensor mixing |
| Unsigned AI diff hunk masquerades as base file | Yes | `0x10` vs `0x11` framing + constant-time SHA-256 check |
| Hidden `TZ` or `LOCALE` leak in build output | Yes | `run_perturbed_double_build()` compares perturbed `0x13` digests |
| Trojan-Source BiDi or NUL injection | Yes | `sanitize_text_fail_closed()` halts before JSON parsing |
| Compiler binary backdoor (Trusting Trust) | Out of scope | Pair with diverse double-compiling bootstrap toolchains |
| Org-wide hardware key signing | Out of scope | Pair with Sigstore or hardware HSM signing in release CI |

## 5. Adoption Workflow for Agentic Coding Pipelines

1. **Localize the Crash**: Feed failing and passing coverage bitmatrices to `fault-trairupya prove-fault` or `synth-conjunction` before generating a patch.
2. **Gate Sensor Suites**: Export static-analyzer and multi-OS test statuses with the current `git write-tree` SHA-256 into `fault-trairupya evaluate-bilattice`.
3. **Certify the Patch**: Record base source digests (`0x10`), patch hunks (`0x11`), toolchain spec (`0x12`), and perturbed double-run artifact digests (`0x13`), then run `fault-trairupya certify-patch` to seal a deterministic SHA-256 triage certificate.
