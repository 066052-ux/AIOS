"""Append-only feedback and approval ledger for controlled KEE evolution."""
from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

EVENT_TYPES = {"feedback", "outcome", "evaluation"}
PROPOSAL_STATES = {"pending", "approved", "rejected", "implemented", "rolled_back"}


@dataclass(frozen=True)
class EvolutionReport:
    events: tuple[dict[str, Any], ...]
    proposals: tuple[dict[str, Any], ...]
    limitations: tuple[str, ...]


class EvolutionLedger:
    """In-memory validated ledger; persistence and code mutation are intentionally external."""

    def __init__(self, events: list[dict[str, Any]] | None = None,
                 proposals: list[dict[str, Any]] | None = None) -> None:
        self.events: dict[str, dict[str, Any]] = {}
        self.proposals: dict[str, dict[str, Any]] = {}
        for event in events or []:
            self.add_event(event)
        for proposal in proposals or []:
            self.add_proposal(proposal)

    def add_event(self, event: dict[str, Any]) -> None:
        if not isinstance(event, dict):
            raise ValueError("event must be an object")
        eid, kind = event.get("id"), event.get("type")
        if not isinstance(eid, str) or not eid.strip():
            raise ValueError("event requires a non-empty id")
        if eid in self.events:
            raise ValueError(f"duplicate event id: {eid}")
        if kind not in EVENT_TYPES:
            raise ValueError(f"unsupported event type: {kind}")
        if not isinstance(event.get("summary"), str) or not event["summary"].strip():
            raise ValueError("event requires a non-empty summary")
        if not isinstance(event.get("timestamp"), str) or not event["timestamp"].strip():
            raise ValueError("event requires an explicit timestamp")
        if event.get("result") not in {None, "success", "failure", "partial", "unknown"}:
            raise ValueError("event result must be success, failure, partial, unknown or null")
        normalized = dict(event)
        normalized.setdefault("task_id", None)
        normalized.setdefault("artifact_refs", [])
        normalized.setdefault("metrics", {})
        self.events[eid] = normalized

    def add_proposal(self, proposal: dict[str, Any]) -> None:
        if not isinstance(proposal, dict):
            raise ValueError("proposal must be an object")
        pid = proposal.get("id")
        if not isinstance(pid, str) or not pid.strip():
            raise ValueError("proposal requires a non-empty id")
        if pid in self.proposals:
            raise ValueError(f"duplicate proposal id: {pid}")
        if not isinstance(proposal.get("problem"), str) or not proposal["problem"].strip():
            raise ValueError("proposal requires a problem statement")
        if not isinstance(proposal.get("change"), str) or not proposal["change"].strip():
            raise ValueError("proposal requires a proposed change")
        if proposal.get("status", "pending") != "pending":
            raise ValueError("new proposals must start pending")
        refs = proposal.get("evidence_event_ids", [])
        if not isinstance(refs, list) or any(x not in self.events for x in refs):
            raise ValueError("proposal evidence_event_ids must reference existing events")
        normalized = dict(proposal)
        normalized["status"] = "pending"
        normalized.setdefault("risk", "unassessed")
        normalized.setdefault("tests_required", [])
        normalized.setdefault("rollback_ref", None)
        self.proposals[pid] = normalized

    def decide(self, proposal_id: str, decision: str, *, reviewer: str,
               regression_passed: bool = False, rollback_ref: str | None = None) -> dict[str, Any]:
        if proposal_id not in self.proposals:
            raise ValueError(f"unknown proposal id: {proposal_id}")
        if not isinstance(reviewer, str) or not reviewer.strip():
            raise ValueError("an explicit reviewer is required")
        if decision not in {"approve", "reject", "implement", "rollback"}:
            raise ValueError("decision must be approve, reject, implement or rollback")
        proposal = dict(self.proposals[proposal_id])
        state = proposal["status"]
        if decision == "approve":
            if state != "pending":
                raise ValueError("only pending proposals can be approved")
            proposal["status"] = "approved"
        elif decision == "reject":
            if state != "pending":
                raise ValueError("only pending proposals can be rejected")
            proposal["status"] = "rejected"
        elif decision == "implement":
            if state != "approved":
                raise ValueError("only approved proposals can be implemented")
            if not regression_passed:
                raise ValueError("implementation requires passing regression checks")
            proposal["status"] = "implemented"
        else:
            if state != "implemented":
                raise ValueError("only implemented proposals can be rolled back")
            if not isinstance(rollback_ref, str) or not rollback_ref.strip():
                raise ValueError("rollback requires a concrete rollback_ref")
            proposal["status"] = "rolled_back"
            proposal["rollback_ref"] = rollback_ref
        proposal["reviewer"] = reviewer
        self.proposals[proposal_id] = proposal
        return dict(proposal)

    def propose_from_failures(self, *, proposal_id: str, problem: str, change: str,
                              evidence_event_ids: list[str]) -> dict[str, Any]:
        if not evidence_event_ids:
            raise ValueError("at least one failure event is required")
        events = [self.events.get(x) for x in evidence_event_ids]
        if any(x is None or x["result"] != "failure" for x in events):
            raise ValueError("proposal evidence must reference recorded failure events")
        proposal = {
            "id": proposal_id, "problem": problem, "change": change,
            "evidence_event_ids": evidence_event_ids, "status": "pending",
            "risk": "requires_review", "tests_required": ["unit", "regression", "compatibility"],
            "rollback_ref": None,
        }
        self.add_proposal(proposal)
        return dict(self.proposals[proposal_id])

    def report(self) -> EvolutionReport:
        return EvolutionReport(
            events=tuple(self.events[k] for k in sorted(self.events)),
            proposals=tuple(self.proposals[k] for k in sorted(self.proposals)),
            limitations=(
                "This ledger records feedback and proposals; it does not autonomously modify source code or trusted knowledge.",
                "Approval is explicit and separate from implementation; implementation requires passing regression checks.",
                "A rollback reference is recorded, but restoring external artifacts must be performed and verified by the host system.",
                "Timestamps and metrics are supplied by the caller and are not independently authenticated.",
            ),
        )


def evolution_to_dict(report: EvolutionReport) -> dict[str, Any]:
    return asdict(report)


def process_evolution(payload: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise ValueError("evolution payload must be an object")
    ledger = EvolutionLedger(payload.get("events", []), payload.get("proposals", []))
    action = payload.get("action", "report")
    if action == "propose_from_failures":
        proposal = ledger.propose_from_failures(
            proposal_id=payload.get("proposal_id"), problem=payload.get("problem"),
            change=payload.get("change"), evidence_event_ids=payload.get("evidence_event_ids", []))
        return {"proposal": proposal}
    if action == "decide":
        result = ledger.decide(
            payload.get("proposal_id"), payload.get("decision"), reviewer=payload.get("reviewer", ""),
            regression_passed=payload.get("regression_passed", False),
            rollback_ref=payload.get("rollback_ref"))
        return {"proposal": result}
    if action == "report":
        return evolution_to_dict(ledger.report())
    raise ValueError(f"unsupported evolution action: {action}")
