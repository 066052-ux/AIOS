"""F7I fail-closed recovery execution orchestration.

No recovery operation is implemented here. A separately deployed executor,
state reader, durable journal and audit provider must be injected.
"""
from __future__ import annotations
from typing import Callable, Mapping, Protocol
from .recovery_authorization import AuditWriter, OneTimeNonceStore, consume_recovery_authorization

class RecoveryExecutionError(RuntimeError):
    """Execution was rejected or could not be safely confirmed."""

class RecoveryOutcomeUnknown(RecoveryExecutionError):
    """Executor may have acted; never retry automatically without reconciliation."""

class RecoveryStateReader(Protocol):
    def read_state_digest(self, *, tenant_ref: str, stream_ref: str) -> str: ...

class RecoveryExecutionJournal(Protocol):
    def claim_once(self, *, ticket_id: str, idempotency_key: str, request_digest: str) -> bool: ...
    def record_outcome(self, *, ticket_id: str, status: str, outcome_digest: str | None, detail_ref: str | None) -> bool: ...

def execute_authorized_recovery(*, ticket: Mapping[str, object],
    expected_scope: Mapping[str, object], now: str,
    verify_ticket: Callable[[Mapping[str, object]], bool],
    nonce_store: OneTimeNonceStore, state_reader: RecoveryStateReader,
    journal: RecoveryExecutionJournal, audit_writer: AuditWriter,
    executor: Callable[..., Mapping[str, object]]) -> dict[str, object]:
    """Consume an F7H ticket and invoke one allowlisted executor exactly once."""
    if not isinstance(expected_scope, Mapping):
        raise RecoveryExecutionError("expected scope must be an object")
    payload = ticket.get("payload") if isinstance(ticket, Mapping) else None
    if not isinstance(payload, Mapping):
        raise RecoveryExecutionError("authorization ticket payload is required")
    request = payload.get("request")
    if not isinstance(request, Mapping) or dict(request) != dict(expected_scope):
        raise RecoveryExecutionError("ticket scope does not match execution request")
    tenant, stream, ticket_id, request_digest = (
        request.get("tenant_ref"), request.get("stream_ref"),
        ticket.get("ticket_id"), payload.get("request_digest"))
    if not all(isinstance(x, str) and x for x in (tenant, stream, ticket_id, request_digest)):
        raise RecoveryExecutionError("ticket execution identifiers are incomplete")
    try:
        pre_state = state_reader.read_state_digest(tenant_ref=tenant, stream_ref=stream)
    except Exception as exc:
        raise RecoveryExecutionError("pre-execution state provider unavailable") from exc
    if not isinstance(pre_state, str) or pre_state != request.get("state_digest"):
        raise RecoveryExecutionError("pre-execution state differs from approved state")
    try:
        auth = consume_recovery_authorization(ticket=ticket, expected_scope=expected_scope,
            current_state_digest=pre_state, now=now, verify_ticket=verify_ticket,
            nonce_store=nonce_store, audit_writer=audit_writer)
    except Exception as exc:
        raise RecoveryExecutionError("F7H authorization gate rejected execution") from exc
    idempotency_key = "kee-m052-recovery:" + ticket_id
    try:
        claimed = journal.claim_once(ticket_id=ticket_id, idempotency_key=idempotency_key,
                                     request_digest=request_digest)
    except Exception as exc:
        raise RecoveryExecutionError("execution journal unavailable; operation not started") from exc
    if claimed is not True:
        raise RecoveryExecutionError("ticket already claimed or requires manual reconciliation")
    try:
        start_ref = audit_writer.append({"event_type":"recovery_execution_started",
            "ticket_id":ticket_id,"request_digest":request_digest,
            "idempotency_key":idempotency_key,"pre_state_digest":pre_state,"started_at":now})
        if not isinstance(start_ref, str) or not start_ref:
            raise RecoveryExecutionError("execution start audit was not durably confirmed")
    except Exception as exc:
        journal.record_outcome(ticket_id=ticket_id,status="not_started",
                               outcome_digest=None,detail_ref=None)
        raise RecoveryExecutionError("execution start audit unavailable; operation not started") from exc
    try:
        result = executor(tenant_ref=tenant, stream_ref=stream,
            checkpoint_digest=request["checkpoint_digest"], action=request["action"],
            idempotency_key=idempotency_key, expected_pre_state_digest=pre_state)
    except Exception as exc:
        try:
            journal.record_outcome(ticket_id=ticket_id,status="unknown",
                                   outcome_digest=None,detail_ref=start_ref)
            audit_writer.append({"event_type":"recovery_execution_unknown",
                "ticket_id":ticket_id,"audit_start_ref":start_ref,"recorded_at":now})
        finally:
            raise RecoveryOutcomeUnknown("executor outcome is ambiguous; automatic retry is prohibited") from exc
    if not isinstance(result, Mapping) or result.get("status") != "completed":
        journal.record_outcome(ticket_id=ticket_id,status="unknown",outcome_digest=None,detail_ref=start_ref)
        raise RecoveryOutcomeUnknown("executor did not confirm a completed outcome")
    if result.get("pre_state_digest") != pre_state:
        journal.record_outcome(ticket_id=ticket_id,status="unknown",outcome_digest=None,detail_ref=start_ref)
        raise RecoveryOutcomeUnknown("executor pre-state receipt does not match approved state")
    after_digest = result.get("post_state_digest")
    if not isinstance(after_digest, str) or not after_digest:
        journal.record_outcome(ticket_id=ticket_id,status="unknown",outcome_digest=None,detail_ref=start_ref)
        raise RecoveryOutcomeUnknown("executor omitted post-state digest")
    try:
        observed_post = state_reader.read_state_digest(tenant_ref=tenant, stream_ref=stream)
    except Exception as exc:
        journal.record_outcome(ticket_id=ticket_id,status="unknown",outcome_digest=after_digest,detail_ref=start_ref)
        raise RecoveryOutcomeUnknown("post-execution state could not be independently verified") from exc
    if observed_post != after_digest:
        journal.record_outcome(ticket_id=ticket_id,status="unknown",outcome_digest=after_digest,detail_ref=start_ref)
        raise RecoveryOutcomeUnknown("post-execution state does not match executor receipt")
    outcome_ref = result.get("outcome_ref")
    if not isinstance(outcome_ref, str) or not outcome_ref:
        journal.record_outcome(ticket_id=ticket_id,status="unknown",outcome_digest=after_digest,detail_ref=start_ref)
        raise RecoveryOutcomeUnknown("executor omitted durable outcome reference")
    try:
        final_ref = audit_writer.append({"event_type":"recovery_execution_completed",
            "ticket_id":ticket_id,"request_digest":request_digest,"idempotency_key":idempotency_key,
            "pre_state_digest":pre_state,"post_state_digest":after_digest,
            "executor_outcome_ref":outcome_ref,"audit_start_ref":start_ref,"completed_at":now})
        if not isinstance(final_ref, str) or not final_ref:
            raise RecoveryExecutionError("completion audit append was not confirmed")
        recorded = journal.record_outcome(ticket_id=ticket_id,status="completed",
            outcome_digest=after_digest,detail_ref=final_ref)
        if recorded is not True:
            raise RecoveryExecutionError("execution journal did not confirm completed outcome")
    except Exception as exc:
        raise RecoveryOutcomeUnknown("operation completed but final audit/journal confirmation failed; reconcile manually") from exc
    return {"status":"completed","ticket_id":ticket_id,"idempotency_key":idempotency_key,
        "pre_state_digest":pre_state,"post_state_digest":after_digest,
        "authorization_audit_ref":auth["audit_ref"],"execution_audit_ref":final_ref,
        "executor_outcome_ref":outcome_ref,"execution_performed":True}

__all__=["RecoveryExecutionError","RecoveryOutcomeUnknown","RecoveryStateReader",
         "RecoveryExecutionJournal","execute_authorized_recovery"]
