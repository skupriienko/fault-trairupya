"""Zero-dependency deductive debugging, paraconsistent CI bilattice, and patch provenance prover."""

from __future__ import annotations

from fault_trairupya.belnap_ci import (
    BOTH,
    FALSE,
    FOUR_VALUES,
    NEITHER,
    TRUE,
    evaluate_bilattice,
    fde_neg,
    knowledge_join,
    knowledge_meet,
    quarantine_flaky_symbols,
    truth_and,
    truth_or,
)
from fault_trairupya.build_provenance import (
    DOMAIN_BUILD_ARTIFACT,
    DOMAIN_PATCH_HUNK,
    DOMAIN_SOURCE_BLOB,
    DOMAIN_TOOLCHAIN_SPEC,
    canonicalize_hunk_text,
    domain_sha256_hex,
    run_perturbed_double_build,
    verify_domain_digest_constant_time,
    verify_patch_provenance_cut,
)
from fault_trairupya.contracts import (
    MAX_PAKSA_PREDS,
    MAX_STDIN_BYTES,
    MAX_WIRE_CHARS,
    canonical_json,
    invariant_contract,
    rule_contract,
    sanitize_text_fail_closed,
    sha256_text,
)
from fault_trairupya.pipeline import certify_patch
from fault_trairupya.report import (
    render_ascii_report,
    render_html_report,
    render_report,
    render_svg_report,
)
from fault_trairupya.trairupya_fault import (
    HETVABHASA_CLASSES,
    prove_fault_localization,
    synthesize_conjunctive_signs,
)

__version__ = "0.1.0"

__all__ = [
    "BOTH",
    "DOMAIN_BUILD_ARTIFACT",
    "DOMAIN_PATCH_HUNK",
    "DOMAIN_SOURCE_BLOB",
    "DOMAIN_TOOLCHAIN_SPEC",
    "FALSE",
    "FOUR_VALUES",
    "HETVABHASA_CLASSES",
    "MAX_PAKSA_PREDS",
    "MAX_STDIN_BYTES",
    "MAX_WIRE_CHARS",
    "NEITHER",
    "TRUE",
    "__version__",
    "canonical_json",
    "canonicalize_hunk_text",
    "certify_patch",
    "domain_sha256_hex",
    "evaluate_bilattice",
    "fde_neg",
    "invariant_contract",
    "knowledge_join",
    "knowledge_meet",
    "prove_fault_localization",
    "quarantine_flaky_symbols",
    "render_ascii_report",
    "render_html_report",
    "render_report",
    "render_svg_report",
    "rule_contract",
    "run_perturbed_double_build",
    "sanitize_text_fail_closed",
    "sha256_text",
    "synthesize_conjunctive_signs",
    "truth_and",
    "truth_or",
    "verify_domain_digest_constant_time",
    "verify_patch_provenance_cut",
]
