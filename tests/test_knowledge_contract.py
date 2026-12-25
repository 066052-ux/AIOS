import pytest

from kee.knowledge_contract import (
    SCHEMA_VERSION, canonical_json, normalize_record, record_fingerprint, validate_record,
)


def valid_record():
    return {
        "id": "formula-1", "type": "formula", "content": {"expression": "F=m*a"},
        "status": "provisional", "provenance": [{"source_id": "src-1", "claim_or_support": "defines relation"}],
        "created_at": "2026-12-25T00:00:00Z", "schema_version": SCHEMA_VERSION,
        "domain": ["physics"], "assumptions": ["classical mechanics"],
        "symbols": [{"symbol": "F", "meaning": "force", "unit": "N"}],
        "relations": [{"relation": "derived_from", "target_id": "law-1"}],
    }


def test_valid_record_normalizes_without_mutating_input():
    source = valid_record()
    normalized = normalize_record(source)
    assert normalized == source
    assert normalized is not source
    assert normalized["provenance"] is not source["provenance"]


def test_invalid_required_fields_and_status_are_reported():
    errors = validate_record({"id": "", "type": "unknown", "status": "trusted"})
    assert any("missing required field" in e for e in errors)
    assert "id must be a non-empty string" in errors
    assert "type is not a supported knowledge type" in errors
    assert "status is not a supported knowledge status" in errors


def test_provenance_and_timestamp_are_required_and_validated():
    item = valid_record()
    item["provenance"] = [{"source_id": "", "claim_or_support": ""}]
    item["created_at"] = "yesterday"
    errors = validate_record(item)
    assert "each provenance item requires source_id and claim_or_support" in errors
    assert "created_at must be an ISO-8601 datetime" in errors


def test_fingerprint_is_order_independent_and_sensitive_to_content():
    a = valid_record()
    b = dict(reversed(list(a.items())))
    assert canonical_json(a) == canonical_json(b)
    assert record_fingerprint(a) == record_fingerprint(b)
    b["content"] = {"expression": "E=m*c^2"}
    assert record_fingerprint(a) != record_fingerprint(b)


def test_non_json_values_and_non_finite_numbers_fail_closed():
    item = valid_record()
    item["content"] = {"value": float("nan")}
    assert "record must contain finite JSON-compatible values" in validate_record(item)
    with pytest.raises(ValueError):
        normalize_record(item)


def test_unknown_schema_version_is_rejected():
    item = valid_record()
    item["schema_version"] = "99.0"
    assert "schema_version must equal 1.0" in validate_record(item)
