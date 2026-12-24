import pytest

from kee.synthesis import Claim, Evidence, synthesize


def ev(eid, sid, stance, **kwargs):
    return Evidence(evidence_id=eid, source_id=sid, claim_id="c1", stance=stance, **kwargs)


def test_supporting_evidence_produces_provisional_not_verified():
    report = synthesize([Claim("c1", "A claim")], [ev("e1", "s1", "supports", quality=0.9, directness=0.8)])
    item = report.assessments[0]
    assert item.status == "provisional"
    assert item.support_score == 0.72
    assert item.confidence == 1.0


def test_conflicting_independent_evidence_is_preserved():
    report = synthesize([Claim("c1", "A claim")], [
        ev("e1", "s1", "supports"), ev("e2", "s2", "refutes")
    ])
    assert report.assessments[0].status == "conflicted"
    assert report.status == "conflicted"


def test_duplicate_evidence_id_is_not_counted_twice():
    report = synthesize([Claim("c1", "A claim")], [
        ev("e1", "s1", "supports"), ev("e1", "s1", "supports", quality=1.0)
    ])
    assert report.assessments[0].support_score == pytest.approx(0.49)
    assert report.duplicate_evidence_ids == ("e1",)


def test_same_independence_group_does_not_inflate_support():
    report = synthesize([Claim("c1", "A claim")], [
        ev("e1", "s1", "supports", quality=0.8, independence_group="study-a"),
        ev("e2", "s2", "supports", quality=1.0, independence_group="study-a")
    ])
    assert report.assessments[0].support_score == 0.7


def test_no_evidence_is_unknown():
    report = synthesize([Claim("c1", "A claim")], [])
    assert report.assessments[0].status == "unknown"
    assert report.assessments[0].confidence is None


def test_observational_evidence_warns_against_causal_claim():
    report = synthesize([Claim("c1", "A causes B")], [
        ev("e1", "s1", "supports", evidence_type="observational")
    ])
    assert any("does not establish causation" in x for x in report.assessments[0].limitations)


def test_unknown_claim_reference_rejected():
    with pytest.raises(ValueError, match="unknown claim_id"):
        synthesize([Claim("c1", "A claim")], [
            Evidence("e1", "s1", "missing", "supports")
        ])


def test_bad_weights_rejected():
    with pytest.raises(ValueError):
        ev("e1", "s1", "supports", quality=1.2)
