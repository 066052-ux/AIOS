import pytest

from kee.knowledge_monitor import monitor_knowledge_updates


def evidence(eid, stance="supports", claim="c1", domain="physics", **extra):
    return {"evidence_id": eid, "claim_id": claim, "source_id": f"src-{eid}",
            "stance": stance, "domain": domain, **extra}


def record(rid="k1", evidence_ids=None, status="provisional", claim="c1"):
    return {"id": rid, "claim_id": claim, "status": status,
            "evidence_ids": evidence_ids if evidence_ids is not None else ["e1"]}


def test_changed_referenced_evidence_triggers_revalidation():
    old = [evidence("e1")]
    new = [{**evidence("e1"), "method": "updated"}]
    result = monitor_knowledge_updates([record()], old, new)
    event = result["events"][0]
    assert "revalidate_knowledge_record" in event["recommended_actions"]
    assert event["changed_dependency_ids"] == ["e1"]


def test_added_opposing_evidence_triggers_conflict_review():
    result = monitor_knowledge_updates(
        [record()], [evidence("e1")],
        [evidence("e1"), evidence("e2", stance="refutes")])
    assert "human_conflict_review" in result["events"][0]["recommended_actions"]


def test_removed_dependency_requires_human_verification_not_retraction():
    result = monitor_knowledge_updates([record()], [evidence("e1")], [])
    event = result["events"][0]
    assert "verify_possible_retraction_or_snapshot_omission" in event["recommended_actions"]
    assert event["event_status"] == "review_required"


def test_stale_evidence_triggers_freshness_reassessment():
    old = [evidence("e1", publication_date="2020-01-01")]
    new = [evidence("e1", publication_date="2020-01-01")]
    result = monitor_knowledge_updates(
        [record()], old, new, as_of="2026-01-01",
        freshness_days_by_domain={"physics": 30})
    assert "freshness_reassessment" in result["events"][0]["recommended_actions"]


def test_unaffected_or_deprecated_records_are_not_flagged():
    result = monitor_knowledge_updates(
        [record("k1", ["e1"]), record("k2", ["e1"], status="deprecated")],
        [evidence("e1")], [evidence("e1")])
    assert result["events"] == []
    assert result["status"] == "no_affected_knowledge_detected"


def test_duplicate_ids_and_invalid_dependencies_rejected():
    with pytest.raises(ValueError, match="duplicate knowledge record id"):
        monitor_knowledge_updates([record(), record()], [], [])
    with pytest.raises(ValueError, match="must be unique"):
        monitor_knowledge_updates([record(evidence_ids=["e1", "e1"])], [], [])


def test_event_hashes_are_deterministic():
    args = ([record()], [evidence("e1")], [{**evidence("e1"), "revision": 2}])
    a = monitor_knowledge_updates(*args)
    b = monitor_knowledge_updates(*args)
    assert a["snapshot"] == b["snapshot"]
