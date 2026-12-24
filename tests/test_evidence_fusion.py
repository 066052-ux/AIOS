import pytest

from kee.evidence_fusion import analyze_evidence_fusion


def ev(eid, stance="supports", source="s1", group=None, **extra):
    return {"evidence_id": eid, "claim_id": "c1", "source_id": source,
            "stance": stance, "independence_group": group, **extra}


def test_clear_support_dominance_with_declared_intervals():
    result = analyze_evidence_fusion(
        [{"claim_id": "c1", "text": "Claim"}],
        [ev("e1", quality_low=.8, quality_high=.9, directness=.9),
         ev("e2", source="s2", quality=.7, directness=.8),
         ev("e3", stance="refutes", source="s3", quality=.1, directness=.2)])
    item = result["assessments"][0]
    assert item["status"] == "support_dominant_within_declared_intervals"
    assert item["support_interval"]["lower"] > item["refute_interval"]["upper"]


def test_opposing_evidence_preserves_conflict():
    result = analyze_evidence_fusion(
        [{"claim_id": "c1", "text": "Claim"}],
        [ev("e1"), ev("e2", stance="refutes", source="s2")])
    assert result["assessments"][0]["status"] == "conflicted_or_overlapping_intervals"


def test_same_independence_group_is_not_double_counted():
    result = analyze_evidence_fusion(
        [{"claim_id": "c1", "text": "Claim"}],
        [ev("e1", group="shared", quality=.8), ev("e2", source="s2", group="shared", quality=.9)])
    item = result["assessments"][0]
    assert item["independence_group_count"] == 1
    assert item["support_interval"]["upper"] == .9


def test_leave_one_group_out_flags_single_group_dependence():
    result = analyze_evidence_fusion(
        [{"claim_id": "c1", "text": "Claim"}],
        [ev("e1"), ev("e2", stance="refutes", source="s2")])
    assert result["assessments"][0]["single_group_sensitive"] is True


def test_unknown_claim_without_evidence():
    result = analyze_evidence_fusion([{"claim_id": "c1", "text": "Claim"}], [])
    assert result["assessments"][0]["status"] == "unknown"


def test_duplicate_and_invalid_records_rejected():
    with pytest.raises(ValueError, match="duplicate evidence_id"):
        analyze_evidence_fusion([{"claim_id": "c1", "text": "Claim"}], [ev("e1"), ev("e1", source="s2")])
    with pytest.raises(ValueError, match="unknown claim_id"):
        analyze_evidence_fusion([{"claim_id": "c1", "text": "Claim"}], [{**ev("e1"), "claim_id": "c2"}])
    with pytest.raises(ValueError, match="between 0 and 1"):
        analyze_evidence_fusion([{"claim_id": "c1", "text": "Claim"}], [ev("e1", quality=1.5)])


def test_invalid_interval_order_rejected():
    with pytest.raises(ValueError, match="cannot exceed"):
        analyze_evidence_fusion([{"claim_id": "c1", "text": "Claim"}], [ev("e1", quality_low=.8, quality_high=.2)])
