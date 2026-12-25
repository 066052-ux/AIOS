from kee.discovery_engine import discover_knowledge


def _record(rid, expression="F = m * a", status="provisional", relations=None):
    return {
        "id": rid, "type": "formula", "content": {"expression": expression, "keywords": ["Newton", "force", "acceleration"]},
        "status": status,
        "provenance": [{"source_id": "src-" + rid, "claim_or_support": "source record"}],
        "created_at": "2026-12-25T00:00:00Z", "schema_version": "1.0",
        "domain": ["physics"], "symbols": [],
        "relations": relations or [],
    }


def test_discovery_engine_returns_structured_trace_and_retrieval():
    result = discover_knowledge("Newton force acceleration", [
        _record("force-law")
    ])
    assert result["algorithm_version"] == "0.32.0"
    assert result["problem"]["task_type"] == "ANSWER"
    assert result["retrieval"]["retrieval"]["results"][0]["canonical_id"] == "force-law"
    assert result["trace"]["retrieved_record_ids"] == ["force-law"]


def test_discovery_engine_reports_explicit_conflict_and_research_gap():
    records = [
        _record("force-law", relations=[
            {"relation": "contradicts", "target_id": "other-law"}
        ]),
        _record("other-law", expression="F = k * x"),
    ]
    result = discover_knowledge("force law", records)
    assert result["knowledge_graph"]["conflicts"]
    assert result["status"] == "qualified"
    assert any("冲突" in item for item in result["research_gaps"])


def test_discovery_engine_is_deterministic_and_does_not_upgrade_status():
    record = _record("candidate-law")
    first = discover_knowledge("force acceleration", [record])
    second = discover_knowledge("force acceleration", [record])
    assert first["trace"]["input_sha256"] == second["trace"]["input_sha256"]
    assert record["status"] == "provisional"


def test_discovery_engine_rejects_invalid_inputs():
    import pytest
    with pytest.raises(ValueError, match="non-empty string"):
        discover_knowledge(" ", [])
    with pytest.raises(ValueError, match="between 1 and 100"):
        discover_knowledge("query", [], limit=0)
