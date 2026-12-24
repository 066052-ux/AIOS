import pytest

from kee.evidence_reconciliation import reconcile_evidence


def ev(eid, stance="supports", **extra):
    return {"evidence_id": eid, "claim_id": "c1", "source_id": f"s-{eid}",
            "stance": stance, **extra}


def test_detects_opposing_evidence_without_resolving_truth():
    result = reconcile_evidence([], [ev("e1"), ev("e2", "refutes")])
    assert result["status"] == "conflicts_detected"
    assert result["conflicts"][0]["claim_id"] == "c1"
    assert result["review_required"] is True


def test_snapshot_changes_are_explicit_and_deterministic():
    old = [ev("e1"), ev("e2")]
    new = [ev("e1", "refutes"), ev("e3")]
    result = reconcile_evidence(old, new)
    assert result["changes"] == {"added": ["e3"], "removed": ["e2"], "changed": ["e1"]}
    assert [x["event_type"] for x in result["events"]] == [
        "evidence_added", "evidence_removed", "evidence_changed",
        "claim_conflict_detected"
    ]


def test_freshness_uses_only_caller_supplied_policy():
    records = [ev("e1", publication_date="2020-01-01", domain="economics")]
    result = reconcile_evidence([], records, as_of="2026-01-01",
                                freshness_days_by_domain={"economics": 365})
    assert result["freshness_reviews"][0]["status"] == "outside_caller_defined_freshness_window"
    assert result["review_required"] is True


def test_source_priority_is_reported_not_interpreted():
    records = [ev("e1"), ev("e2")]
    result = reconcile_evidence(records, records,
                                source_priority={"s-e1": 1, "s-e2": 2})
    assert result["caller_defined_source_priority"] == [
        {"source_id": "s-e1", "priority": 1}, {"source_id": "s-e2", "priority": 2}
    ]
    assert result["status"] == "no_material_change_detected"


def test_removed_evidence_is_not_assumed_retracted():
    result = reconcile_evidence([ev("e1")], [])
    assert result["changes"]["removed"] == ["e1"]
    assert "retracted" not in str(result["events"])


def test_invalid_inputs_are_rejected():
    with pytest.raises(ValueError, match="duplicate"):
        reconcile_evidence([], [ev("e1"), ev("e1")])
    with pytest.raises(ValueError, match="as_of"):
        reconcile_evidence([], [], as_of="yesterday")
    with pytest.raises(ValueError, match="freshness"):
        reconcile_evidence([], [], freshness_days_by_domain={"x": -1})
