from kee.core import (
    KEEEngine, KEEError, KEERequest, TaskType,
    classify_task, validate_knowledge_record,
)


def test_task_classification():
    assert classify_task("请分析深圳城市更新") is TaskType.ANALYSIS
    assert classify_task("帮我研究行业趋势") is TaskType.RESEARCH
    assert classify_task("今天天气如何") is TaskType.ANSWER


def test_explicit_task_overrides_classifier():
    result = KEEEngine().run(KEERequest("分析这个问题", task_type=TaskType.DECISION))
    assert result.task_type == "DECISION"


def test_engine_returns_structured_plan():
    result = KEEEngine().run(KEERequest("优化知识检索", context={"domains": ["AI", "数学", "AI"]}))
    assert result.status == "structured"
    assert result.problem["domain_hints"] == ["AI", "数学"]
    assert "run_regression_suite" in result.next_actions


def test_empty_query_rejected():
    try:
        KEERequest("   ")
    except KEEError:
        return
    raise AssertionError("expected KEEError")


def test_knowledge_record_validation():
    record = {
        "id": "formula-001",
        "type": "formula",
        "content": "E = m*c^2",
        "status": "verified",
        "provenance": [{"source_id": "src-001", "claim_or_support": "canonical reference"}],
        "created_at": "2026-12-25T00:00:00Z",
        "schema_version": "1.0.0",
    }
    assert validate_knowledge_record(record) == []
    assert "type is not a supported knowledge type" in validate_knowledge_record({**record, "type": "magic"})
