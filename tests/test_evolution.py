import pytest

from kee.evolution import EvolutionLedger, process_evolution


def failure_event():
    return {"id": "ev1", "type": "outcome", "timestamp": "2026-12-25T00:00:00Z",
            "summary": "Regression test failed", "result": "failure", "task_id": "M008"}


def test_failure_creates_pending_proposal_not_automatic_change():
    ledger = EvolutionLedger([failure_event()])
    proposal = ledger.propose_from_failures(proposal_id="p1", problem="Graph parser failure",
                                             change="Add parser regression coverage",
                                             evidence_event_ids=["ev1"])
    assert proposal["status"] == "pending"
    assert proposal["risk"] == "requires_review"


def test_approval_implementation_and_rollback_gates():
    ledger = EvolutionLedger([failure_event()], [{
        "id": "p1", "problem": "Bug", "change": "Fix bug",
        "evidence_event_ids": ["ev1"], "status": "pending"
    }])
    with pytest.raises(ValueError, match="passing regression"):
        ledger.decide("p1", "implement", reviewer="human", regression_passed=False)
    ledger.decide("p1", "approve", reviewer="human")
    with pytest.raises(ValueError, match="passing regression"):
        ledger.decide("p1", "implement", reviewer="human")
    ledger.decide("p1", "implement", reviewer="human", regression_passed=True)
    with pytest.raises(ValueError, match="rollback_ref"):
        ledger.decide("p1", "rollback", reviewer="human")
    result = ledger.decide("p1", "rollback", reviewer="human", rollback_ref="commit:abc123")
    assert result["status"] == "rolled_back"


def test_proposal_requires_failure_evidence():
    ledger = EvolutionLedger([dict(failure_event(), result="success")])
    with pytest.raises(ValueError, match="failure events"):
        ledger.propose_from_failures(proposal_id="p1", problem="x", change="y",
                                      evidence_event_ids=["ev1"])


def test_duplicate_events_and_unknown_evidence_rejected():
    with pytest.raises(ValueError, match="duplicate event"):
        EvolutionLedger([failure_event(), failure_event()])
    with pytest.raises(ValueError, match="existing events"):
        EvolutionLedger([], [{"id": "p1", "problem": "x", "change": "y",
                              "evidence_event_ids": ["missing"]}])


def test_decision_requires_reviewer_and_valid_transition():
    ledger = EvolutionLedger([failure_event()])
    ledger.propose_from_failures(proposal_id="p1", problem="x", change="y",
                                 evidence_event_ids=["ev1"])
    with pytest.raises(ValueError, match="reviewer"):
        ledger.decide("p1", "approve", reviewer="")
    with pytest.raises(ValueError, match="only pending"):
        ledger.decide("p1", "implement", reviewer="human")


def test_json_workflow_reports_append_only_evidence_and_proposal():
    result = process_evolution({
        "action": "propose_from_failures", "events": [failure_event()],
        "proposal_id": "p1", "problem": "Failed regression", "change": "Add regression test",
        "evidence_event_ids": ["ev1"]})
    assert result["proposal"]["status"] == "pending"
