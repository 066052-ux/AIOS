import pytest

from kee.canonical_graph import build_canonical_knowledge_graph


def record(rid, *, kind="formula", status="provisional", relations=None):
    return {
        "id": rid, "type": kind, "content": {"title": rid},
        "status": status,
        "provenance": [{"source_id": "book-1", "claim_or_support": "explicit source"}],
        "created_at": "2026-12-25T00:00:00Z", "schema_version": "1.0",
        "domain": ["physics"], "assumptions": [], "symbols": [],
        "relations": relations or [],
    }


def test_explicit_relations_are_adapted_and_fingerprinted():
    records = [
        record("f1", relations=[{"relation": "derived_from", "target_id": "m1"}]),
        record("m1", kind="model"),
    ]
    result = build_canonical_knowledge_graph(records)
    assert result["status"] == "completed"
    assert len(result["graph"]["edges"]) == 1
    edge = result["graph"]["edges"][0]
    assert edge["source"] == "f1" and edge["target"] == "m1"
    assert edge["status"] == "provisional"
    assert len(result["node_fingerprints"]["f1"]) == 64


def test_neighbor_query_uses_declared_graph_edges():
    records = [
        record("f1", relations=[{"relation": "supports", "target_id": "f2"}]),
        record("f2"),
    ]
    result = build_canonical_knowledge_graph(records, action="neighbors", node_id="f1")
    assert result["graph"]["results"][0]["node"]["id"] == "f2"


def test_conflicted_records_remain_visible_as_conflicts():
    records = [
        record("f1", status="conflicted",
               relations=[{"relation": "contradicts", "target_id": "f2"}]),
        record("f2"),
    ]
    result = build_canonical_knowledge_graph(records, action="conflicts")
    assert len(result["graph"]["results"]) == 1


def test_missing_relation_target_is_rejected_by_graph_contract():
    with pytest.raises(ValueError, match="unknown endpoint"):
        build_canonical_knowledge_graph([
            record("f1", relations=[{"relation": "depends_on", "target_id": "missing"}])
        ])


def test_duplicate_canonical_ids_rejected():
    item = record("f1")
    with pytest.raises(ValueError, match="duplicate canonical record id"):
        build_canonical_knowledge_graph([item, item])


def test_verified_candidate_equivalence_is_not_silently_accepted():
    with pytest.raises(ValueError, match="candidate_equivalent"):
        build_canonical_knowledge_graph([
            record("f1", status="verified",
                   relations=[{"relation": "candidate_equivalent", "target_id": "f2"}]),
            record("f2"),
        ])


def test_unsupported_relation_is_reported_not_inferred():
    result = build_canonical_knowledge_graph([
        record("f1", relations=[{"relation": "looks_like", "target_id": "f2"}]),
        record("f2"),
    ])
    assert result["graph"]["edges"] == ()
    assert result["skipped_relations"][0]["reason"] == "unsupported_graph_relation"


def test_duplicate_source_provenance_does_not_duplicate_source_nodes():
    result = build_canonical_knowledge_graph([
        record("f1"), record("f2")
    ])
    source_nodes = [n for n in result["graph"]["nodes"] if n["type"] == "source"]
    assert len(source_nodes) == 1
