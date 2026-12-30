"""Tier-3 property tests: Belnap bilattice algebra, FDE explosion-freedom, Trairupya & Parity."""

from __future__ import annotations

from typing import Any

from hypothesis import given, settings
from hypothesis import strategies as st

from fault_trairupya.belnap_ci import (
    BOTH,
    FALSE,
    FOUR_VALUES,
    NEITHER,
    TRUE,
    eval_belnap_op,
    evaluate_bilattice,
    fde_entails_designated,
    fde_neg,
    knowledge_join,
    knowledge_meet,
    truth_and,
    truth_or,
)
from fault_trairupya.build_provenance import verify_patch_provenance_cut
from fault_trairupya.trairupya_fault import (
    prove_fault_localization,
    synthesize_conjunctive_signs,
)

settings.register_profile("no_db", database=None, deadline=None)
settings.load_profile("no_db")


def test_exhaustive_64_belnap_bilattice_laws_and_rust_parity() -> None:
    """Verify all FOUR_2 bilattice identities and Rust/Python truth-table parity across 4^3=64."""
    for a in FOUR_VALUES:
        assert fde_neg(fde_neg(a)) == a
        assert eval_belnap_op("fde_neg", a, use_rust=True) == eval_belnap_op(
            "fde_neg", a, use_rust=False
        )
        assert truth_and(FALSE, a) == FALSE
        assert truth_and(TRUE, a) == a
        assert truth_or(TRUE, a) == TRUE
        assert truth_or(FALSE, a) == a
        assert knowledge_join(NEITHER, a) == a
        assert knowledge_join(BOTH, a) == BOTH
        assert knowledge_meet(BOTH, a) == a
        assert knowledge_meet(NEITHER, a) == NEITHER

        for b in FOUR_VALUES:
            for op in ("truth_and", "truth_or", "knowledge_join", "knowledge_meet"):
                assert eval_belnap_op(op, a, b, use_rust=True) == eval_belnap_op(
                    op, a, b, use_rust=False
                )
            # Commutativity & De Morgan duality
            assert truth_and(a, b) == truth_and(b, a)
            assert truth_or(a, b) == truth_or(b, a)
            assert knowledge_join(a, b) == knowledge_join(b, a)
            assert knowledge_meet(a, b) == knowledge_meet(b, a)
            assert fde_neg(truth_and(a, b)) == truth_or(fde_neg(a), fde_neg(b))
            assert fde_neg(truth_or(a, b)) == truth_and(fde_neg(a), fde_neg(b))
            assert fde_neg(knowledge_join(a, b)) == knowledge_join(fde_neg(a), fde_neg(b))
            assert fde_neg(knowledge_meet(a, b)) == knowledge_meet(fde_neg(a), fde_neg(b))

            for c in FOUR_VALUES:
                # Associativity & Bilattice interlacing distributive laws
                assert truth_and(truth_and(a, b), c) == truth_and(a, truth_and(b, c))
                assert truth_or(truth_or(a, b), c) == truth_or(a, truth_or(b, c))
                assert knowledge_join(knowledge_join(a, b), c) == knowledge_join(
                    a, knowledge_join(b, c)
                )
                assert truth_and(knowledge_join(a, b), c) == knowledge_join(
                    truth_and(a, c), truth_and(b, c)
                )
                assert knowledge_join(truth_and(a, b), c) == truth_and(
                    knowledge_join(a, c), knowledge_join(b, c)
                )


def test_fde_paraconsistent_explosion_freedom() -> None:
    """Prove p & ~p at p=BOTH does not FDE-entail q when q in {FALSE, NEITHER}."""
    contradiction = truth_and(BOTH, fde_neg(BOTH))
    assert contradiction == BOTH
    assert fde_entails_designated(contradiction, FALSE) is False
    assert fde_entails_designated(contradiction, NEITHER) is False


@st.composite
def _trace_corpus_strategy(draw: st.DrawFn) -> dict[str, Any]:
    n_preds = draw(st.integers(min_value=1, max_value=12))
    n_sap = draw(st.integers(min_value=0, max_value=6))
    n_vip = draw(st.integers(min_value=1, max_value=6))
    bit_row = st.lists(st.integers(min_value=0, max_value=1), min_size=n_preds, max_size=n_preds)
    return {
        "predicates": [f"p_{i}" for i in range(n_preds)],
        "instrumented": draw(bit_row),
        "paksa_trace": {"id": "t_paksa", "bits": draw(bit_row)},
        "sapaksa_traces": [{"id": f"s_{i}", "bits": draw(bit_row)} for i in range(n_sap)],
        "vipaksa_traces": [{"id": f"v_{i}", "bits": draw(bit_row)} for i in range(n_vip)],
    }


@settings(max_examples=50, deadline=None, database=None)
@given(corpus=_trace_corpus_strategy())
def test_property_trairupya_zero_vipaksa_invariant_and_rust_parity(
    corpus: dict[str, Any],
) -> None:
    res_r = prove_fault_localization(corpus, use_rust=True)
    res_p = prove_fault_localization(corpus, use_rust=False)
    assert res_r == res_p

    for ev in res_r["evaluations"]:
        if ev["verdict"] == "WHITE":
            assert ev["instrumented"] is True
            assert ev["paksa_hit"] == 1
            assert ev["sapaksa_hits"] >= 1
            assert ev["vipaksa_hits"] == 0
            assert ev["hetvabhasa"] is None
        else:
            assert ev["hetvabhasa"] in {
                "ASIDDHA",
                "VIRUDDHA",
                "SADHARANA_ANAIKANTIKA",
                "ASADHARANA_ANAIKANTIKA",
            }


@settings(max_examples=40, deadline=None, database=None)
@given(corpus=_trace_corpus_strategy())
def test_property_conjunctive_synth_rust_parity_and_minimality(corpus: dict[str, Any]) -> None:
    syn_r = synthesize_conjunctive_signs(corpus, use_rust=True)
    syn_p = synthesize_conjunctive_signs(corpus, use_rust=False)
    assert syn_r == syn_p
    singles = set(syn_r["single_tekmeria"])
    for item in syn_r["conjunctive_tekmeria"]:
        pair = item["predicates"]
        assert pair[0] not in singles and pair[1] not in singles
        assert item["sapaksa_hits"] >= 1
        assert item["vipaksa_hits"] == 0


@settings(max_examples=40, deadline=None, database=None)
@given(
    obs_specs=st.lists(
        st.tuples(
            st.integers(min_value=0, max_value=39),
            st.sampled_from(["PASS", "FAIL", "SKIP", "BOTH"]),
            st.sampled_from(["s_alpha", "s_beta", "s_gamma"]),
        ),
        min_size=1,
        max_size=45,
    )
)
def test_property_belnap_order_independence_explosion_isolation_and_rust_parity(
    obs_specs: list[tuple[int, str, str]],
) -> None:
    observations = [
        {"sensor_id": sid, "symbol": f"sym_{idx:02d}", "status": st_name, "tree_sha256": "abcd1234"}
        for idx, st_name, sid in obs_specs
    ]
    bundle_fwd = {
        "expected_tree_sha256": "abcd1234",
        "required_symbols": [f"sym_{i:02d}" for i in range(40)],
        "observations": observations,
    }
    bundle_rev = {
        "expected_tree_sha256": "abcd1234",
        "required_symbols": [f"sym_{i:02d}" for i in range(40)],
        "observations": list(reversed(observations)),
    }
    res_r = evaluate_bilattice(bundle_fwd, use_rust=True)
    res_p = evaluate_bilattice(bundle_fwd, use_rust=False)
    res_rev = evaluate_bilattice(bundle_rev, use_rust=True)
    assert res_r == res_p
    assert res_r == res_rev
    assert len(res_r["packed_words_hex"]) == 2


@settings(max_examples=35, deadline=None, database=None)
@given(
    edge_pairs=st.lists(
        st.tuples(st.integers(min_value=0, max_value=4), st.integers(min_value=1, max_value=5)),
        min_size=1,
        max_size=10,
    ),
    same_double=st.booleans(),
)
def test_property_provenance_mincut_severs_all_unattested_reachability_and_parity(
    edge_pairs: list[tuple[int, int]],
    same_double: bool,
) -> None:
    nodes = [
        {"id": "n0", "kind": "ambient"},
        {"id": "n1", "kind": "source", "attested": True},
        {"id": "n2", "kind": "toolchain", "attested": True},
        {"id": "n3", "kind": "toolchain", "attested": True},
        {"id": "n4", "kind": "toolchain", "attested": True},
        {"id": "n5", "kind": "artifact", "attested": True},
    ]
    edges = [{"src": f"n{u}", "dst": f"n{v}", "capacity": 1} for u, v in edge_pairs if u != v]
    manifest = {
        "nodes": nodes,
        "edges": edges,
        "target_artifacts": ["n5"],
        "double_run": {
            "run1_content": "det_out",
            "run2_content": "det_out" if same_double else "drift_out",
        },
    }
    res_r = verify_patch_provenance_cut(manifest, use_rust=True)
    res_p = verify_patch_provenance_cut(manifest, use_rust=False)
    assert res_r == res_p

    if res_r["unattested_mincut_capacity"] > 0:
        cut_pairs = {(e["src"], e["dst"]) for e in res_r["min_unattested_cut_edges"]}
        healed = dict(manifest)
        healed["edges"] = [e for e in edges if (e["src"], e["dst"]) not in cut_pairs]
        healed_res = verify_patch_provenance_cut(healed, use_rust=True)
        assert healed_res["unattested_mincut_capacity"] == 0


def test_property_monotone_knowledge_growth() -> None:
    """Adding new sensor observations strictly increases or preserves knowledge bits."""
    base = {
        "expected_tree_sha256": "f00d",
        "required_symbols": ["k::s1"],
        "observations": [
            {"sensor_id": "s1", "symbol": "k::s1", "status": "SKIP", "tree_sha256": "f00d"}
        ],
    }
    r0 = evaluate_bilattice(base)["symbol_states"]["k::s1"]["bits"]
    base["observations"].append(
        {"sensor_id": "s2", "symbol": "k::s1", "status": "PASS", "tree_sha256": "f00d"}
    )
    r1 = evaluate_bilattice(base)["symbol_states"]["k::s1"]["bits"]
    base["observations"].append(
        {"sensor_id": "s3", "symbol": "k::s1", "status": "FAIL", "tree_sha256": "f00d"}
    )
    r2 = evaluate_bilattice(base)["symbol_states"]["k::s1"]["bits"]
    assert (r0 & r1) == r0
    assert (r1 & r2) == r1
    assert (r0, r1, r2) == (NEITHER, TRUE, BOTH)
