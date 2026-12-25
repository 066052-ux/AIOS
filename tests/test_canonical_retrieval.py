from kee.canonical_retrieval import search_canonical_records


def record(rid="formula.force", *, status="verified", kind="formula", content=None):
    return {
        "id": rid, "type": kind,
        "content": content if content is not None else {
            "title": "Newton second law", "expression": "F = m * a",
            "keywords": ["force", "mass", "acceleration"],
        },
        "status": status,
        "provenance": [{"source_id": "source-1", "claim_or_support": "definition"}],
        "created_at": "2026-12-25T00:00:00Z", "schema_version": "1.0",
        "domain": ["physics"], "assumptions": ["classical regime"],
        "symbols": [{"symbol": "F", "meaning": "force"}], "relations": [],
    }


def test_canonical_records_search_through_existing_registry():
    result = search_canonical_records([record()], "force mass acceleration", domains=["physics"])
    assert result["status"] == "completed"
    candidate = result["retrieval"]["results"][0]
    assert candidate["canonical_id"] == "formula.force"
    assert len(candidate["canonical_fingerprint"]) == 64


def test_non_formula_model_types_are_not_coerced():
    result = search_canonical_records([record("fact-1", kind="fact")], "force")
    assert result["indexed_record_count"] == 0
    assert result["skipped_records"][0]["reason"] == "unsupported_retrieval_type"


def test_hypotheses_excluded_unless_explicitly_enabled():
    item = record(status="hypothesis")
    default = search_canonical_records([item], "force")
    opted_in = search_canonical_records([item], "force", include_hypotheses=True)
    assert default["indexed_record_count"] == 0
    assert opted_in["indexed_record_count"] == 1


def test_conflicted_unknown_and_deprecated_records_are_excluded():
    items = [record(f"f-{status}", status=status) for status in ("conflicted", "unknown", "deprecated")]
    result = search_canonical_records(items, "force")
    assert result["indexed_record_count"] == 0
    assert len(result["skipped_records"]) == 3


def test_missing_expression_is_reported_not_fabricated():
    item = record(content={"title": "Missing expression"})
    result = search_canonical_records([item], "force")
    assert result["indexed_record_count"] == 0
    assert result["skipped_records"][0]["reason"] == "missing_explicit_expression"


def test_duplicate_canonical_ids_rejected():
    item = record()
    try:
        search_canonical_records([item, item], "force")
    except ValueError as exc:
        assert "duplicate canonical record id" in str(exc)
    else:
        raise AssertionError("duplicate canonical IDs accepted")


def test_invalid_canonical_record_rejected():
    item = record()
    item["status"] = "trusted"
    try:
        search_canonical_records([item], "force")
    except ValueError as exc:
        assert "status is not a supported knowledge status" in str(exc)
    else:
        raise AssertionError("invalid record accepted")
