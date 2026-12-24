import pytest

from kee.knowledge_graph import KnowledgeGraph, query_graph


def sample():
    nodes = [
        {"id": "c1", "type": "concept", "domains": ["physics"]},
        {"id": "v1", "type": "variable", "domains": ["physics"]},
        {"id": "e1", "type": "evidence"},
        {"id": "c2", "type": "concept", "domains": ["economics"]},
    ]
    edges = [
        {"id": "r1", "source": "c1", "target": "v1", "relation": "uses_variable",
         "status": "provisional", "evidence_ids": ["e1"]},
        {"id": "r2", "source": "v1", "target": "c2", "relation": "candidate_equivalent",
         "status": "candidate"},
    ]
    return nodes, edges


def test_graph_validates_and_reports_orphans():
    nodes, edges = sample()
    report = KnowledgeGraph(nodes, edges).report()
    assert report.status == "provisional"
    assert report.orphan_node_ids == ()


def test_duplicate_node_and_missing_endpoint_rejected():
    nodes, edges = sample()
    with pytest.raises(ValueError, match="duplicate node"):
        KnowledgeGraph(nodes + [nodes[0]], edges)
    with pytest.raises(ValueError, match="unknown endpoint"):
        KnowledgeGraph(nodes, edges + [{"id": "bad", "source": "missing", "target": "c1", "relation": "supports"}])


def test_causes_and_verified_candidate_equivalence_rejected():
    nodes, edges = sample()
    with pytest.raises(ValueError, match="causes"):
        KnowledgeGraph(nodes, edges + [{"id": "cause", "source": "c1", "target": "c2", "relation": "causes"}])
    with pytest.raises(ValueError, match="cannot be marked verified"):
        KnowledgeGraph(nodes, [{"id": "eq", "source": "c1", "target": "c2",
                                "relation": "candidate_equivalent", "status": "verified"}])


def test_evidence_references_and_confidence_validated():
    nodes, edges = sample()
    with pytest.raises(ValueError, match="missing/non-evidence"):
        KnowledgeGraph(nodes, [{"id": "r", "source": "c1", "target": "c2",
                                "relation": "supports", "evidence_ids": ["v1"]}])
    with pytest.raises(ValueError, match="confidence"):
        KnowledgeGraph(nodes, [{"id": "r", "source": "c1", "target": "c2",
                                "relation": "supports", "confidence": 1.2}])


def test_neighbors_domain_filter_and_path():
    nodes, edges = sample()
    graph = KnowledgeGraph(nodes, edges)
    assert len(graph.neighbors("c1", domain="physics")) == 1
    assert graph.path("c1", "c2") == ["c1", "v1", "c2"]
    assert graph.path("c1", "e1") is None


def test_conflict_query_preserves_refutations():
    nodes, edges = sample()
    edges.append({"id": "r3", "source": "c1", "target": "c2", "relation": "contradicts", "status": "conflicted"})
    assert len(query_graph({"nodes": nodes, "edges": edges, "action": "conflicts"})["results"]) == 1


def test_orphan_detection_and_invalid_actions():
    nodes, edges = sample()
    nodes.append({"id": "isolated", "type": "source"})
    assert KnowledgeGraph(nodes, edges).report().orphan_node_ids == ("isolated",)
    with pytest.raises(ValueError, match="unsupported graph action"):
        query_graph({"nodes": nodes, "edges": edges, "action": "mutate"})


def test_structural_analogy_is_distinct_from_equivalence():
    nodes = [
        {"id": "f1", "type": "formula", "domains": ["physics"]},
        {"id": "f2", "type": "formula", "domains": ["economics"]},
    ]
    edges = [{"id": "analogy:f1:f2", "source": "f1", "target": "f2",
              "relation": "structurally_analogous", "status": "candidate"}]
    report = KnowledgeGraph(nodes, edges).report()
    assert report.status == "provisional"
