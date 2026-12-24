import pytest

from kee.evidence_quality import assess_evidence_quality


def item(**changes):
    record = {
        "evidence_id": "e1", "claim_id": "c1", "source_id": "s1",
        "stance": "supports", "source_url": "https://example.org/source",
        "publication_date": "2026-01-01", "method": "randomized experiment",
        "evidence_type": "experimental", "limitations": ["single-site"],
        "quality": 0.8, "directness": 0.9,
    }
    record.update(changes)
    return record


def test_complete_metadata_is_not_verified():
    result = assess_evidence_quality([item()])
    assert result["status"] == "metadata_audited_not_verified"
    assert result["record_assessments"][0]["status"] == "metadata_complete_requires_review"


def test_missing_metadata_and_duplicate_ids_are_flagged():
    record = item()
    del record["method"]
    result = assess_evidence_quality([record, dict(record)])
    assert result["status"] == "quality_warnings"
    assert result["duplicate_evidence_ids"] == ["e1"]
    assert "method" in result["record_assessments"][0]["missing_metadata"]


def test_independence_groups_are_counted_from_explicit_metadata():
    result = assess_evidence_quality([
        item(evidence_id="e1", source_id="s1", independence_group="publisher-a"),
        item(evidence_id="e2", source_id="s2", independence_group="publisher-a"),
        item(evidence_id="e3", source_id="s3", independence_group="publisher-b"),
    ])
    assert result["unique_source_count"] == 3
    assert result["independence_group_count"] == 2


def test_observational_causal_claim_is_flagged():
    result = assess_evidence_quality([item(evidence_type="observational", causal_claim=True)])
    assert result["status"] == "quality_warnings"
    assert result["record_assessments"][0]["status"] == "causal_overreach_risk"


def test_invalid_fields_are_rejected():
    with pytest.raises(ValueError, match="stance"):
        assess_evidence_quality([item(stance="maybe")])
    with pytest.raises(ValueError, match="quality"):
        assess_evidence_quality([item(quality=1.5)])


def test_empty_evidence_returns_insufficient():
    assert assess_evidence_quality([])["status"] == "insufficient_evidence"
