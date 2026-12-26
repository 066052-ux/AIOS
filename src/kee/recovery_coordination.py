"""F7K distributed disaster-recovery coordination.

The coordinator separates simulation from execution, requires explicit
multi-party approval for failover, and persists drill claims and audit events.
SQLite is a local reference ledger, not a distributed/WORM production service.
"""
from __future__ import annotations

import hashlib
import json
import math
import sqlite3
import threading
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from kee.recovery_fencing import FencingError, validate_fresh_region_evidence


class DRCoordinationError(RuntimeError):
    """Fail-closed disaster-recovery coordination rejection."""


class DRCoordinationPending(DRCoordinationError):
    """A provider or executor outcome cannot currently be confirmed."""


def _canonical(value: object) -> bytes:
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=False, allow_nan=False).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise DRCoordinationError("value is not canonical JSON data") from exc


def _digest(value: object) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


class SQLiteDrillLedger:
    """Transactional local ledger with unique drill/stream claims and hash-chained audit.

    The append-only triggers protect against accidental mutation through this
    SQLite database connection; they are not a defense against its administrator.
    """

    def __init__(self, connection: sqlite3.Connection) -> None:
        self.connection = connection
        self._lock = threading.RLock()
        self.connection.execute("PRAGMA foreign_keys = ON")
        self.connection.executescript("""
            CREATE TABLE IF NOT EXISTS dr_drills (
                drill_id TEXT PRIMARY KEY,
                tenant_ref TEXT NOT NULL,
                stream_ref TEXT NOT NULL,
                request_digest TEXT NOT NULL,
                status TEXT NOT NULL,
                mode TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS dr_active_streams (
                tenant_ref TEXT NOT NULL,
                stream_ref TEXT NOT NULL,
                drill_id TEXT NOT NULL UNIQUE REFERENCES dr_drills(drill_id),
                PRIMARY KEY (tenant_ref, stream_ref)
            );
            CREATE TABLE IF NOT EXISTS dr_audit (
                sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                drill_id TEXT NOT NULL REFERENCES dr_drills(drill_id),
                event_json TEXT NOT NULL,
                previous_hash TEXT,
                event_hash TEXT NOT NULL UNIQUE
            );
            CREATE TRIGGER IF NOT EXISTS dr_audit_no_update
            BEFORE UPDATE ON dr_audit BEGIN SELECT RAISE(ABORT, 'append-only audit'); END;
            CREATE TRIGGER IF NOT EXISTS dr_audit_no_delete
            BEFORE DELETE ON dr_audit BEGIN SELECT RAISE(ABORT, 'append-only audit'); END;
        """)
        self.connection.commit()

    def claim_once(self, *, drill_id: str, tenant_ref: str, stream_ref: str,
                   request_digest: str, mode: str, now: str) -> bool:
        if not all(isinstance(x, str) and x for x in
                   (drill_id, tenant_ref, stream_ref, request_digest, mode, now)):
            raise DRCoordinationError("drill claim fields must be non-empty strings")
        with self._lock:
            try:
                self.connection.execute("BEGIN IMMEDIATE")
                self.connection.execute(
                    "INSERT INTO dr_drills VALUES (?, ?, ?, ?, 'prepared', ?, ?, ?)",
                    (drill_id, tenant_ref, stream_ref, request_digest, mode, now, now))
                self.connection.execute(
                    "INSERT INTO dr_active_streams VALUES (?, ?, ?)",
                    (tenant_ref, stream_ref, drill_id))
                self._append_locked(drill_id, {
                    "event": "drill_claimed", "request_digest": request_digest,
                    "mode": mode, "at": now})
                self.connection.commit()
                return True
            except sqlite3.IntegrityError:
                self.connection.rollback()
                return False
            except Exception:
                self.connection.rollback()
                raise

    def _append_locked(self, drill_id: str, event: Mapping[str, object]) -> str:
        row = self.connection.execute(
            "SELECT event_hash FROM dr_audit ORDER BY sequence DESC LIMIT 1"
        ).fetchone()
        previous = row[0] if row else None
        payload = {"drill_id": drill_id, "event": dict(event),
                   "previous_hash": previous}
        event_hash = _digest(payload)
        self.connection.execute(
            "INSERT INTO dr_audit (drill_id,event_json,previous_hash,event_hash) VALUES (?,?,?,?)",
            (drill_id, _canonical(dict(event)).decode("utf-8"), previous, event_hash))
        return event_hash

    def transition(self, *, drill_id: str, expected_status: str, new_status: str,
                   event: Mapping[str, object], now: str,
                   release_stream: bool = False) -> bool:
        with self._lock:
            try:
                self.connection.execute("BEGIN IMMEDIATE")
                cursor = self.connection.execute(
                    "UPDATE dr_drills SET status=?, updated_at=? "
                    "WHERE drill_id=? AND status=?",
                    (new_status, now, drill_id, expected_status))
                if cursor.rowcount != 1:
                    self.connection.rollback()
                    return False
                self._append_locked(drill_id, event)
                if release_stream:
                    self.connection.execute(
                        "DELETE FROM dr_active_streams WHERE drill_id=?", (drill_id,))
                self.connection.commit()
                return True
            except Exception:
                self.connection.rollback()
                raise

    def get_drill(self, drill_id: str) -> dict[str, object] | None:
        row = self.connection.execute(
            "SELECT drill_id,tenant_ref,stream_ref,request_digest,status,mode,created_at,updated_at "
            "FROM dr_drills WHERE drill_id=?", (drill_id,)).fetchone()
        if row is None:
            return None
        keys = ("drill_id","tenant_ref","stream_ref","request_digest","status",
                "mode","created_at","updated_at")
        return dict(zip(keys, row))

    def audit_events(self, drill_id: str) -> list[dict[str, object]]:
        rows = self.connection.execute(
            "SELECT event_json,previous_hash,event_hash FROM dr_audit "
            "WHERE drill_id=? ORDER BY sequence", (drill_id,)).fetchall()
        return [{"event": json.loads(row[0]), "previous_hash": row[1],
                 "event_hash": row[2]} for row in rows]

    def verify_audit_chain(self) -> bool:
        previous = None
        rows = self.connection.execute(
            "SELECT drill_id,event_json,previous_hash,event_hash FROM dr_audit ORDER BY sequence"
        ).fetchall()
        for drill_id, event_json, recorded_previous, recorded_hash in rows:
            if recorded_previous != previous:
                return False
            payload = {"drill_id": drill_id, "event": json.loads(event_json),
                       "previous_hash": previous}
            if _digest(payload) != recorded_hash:
                return False
            previous = recorded_hash
        return True


_TRANSITIONS = {
    "prepared": {"start": "executing", "simulate": "simulated", "reject": "failed"},
    "executing": {"complete": "completed", "unknown": "unknown",
                  "fail": "failed", "quarantine": "quarantined"},
    "unknown": {"quarantine": "quarantined"},
    "failed": {"quarantine": "quarantined"},
}


def _number(value: object, field: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise DRCoordinationError(f"{field} must be finite and non-negative")
    result = float(value)
    if not math.isfinite(result) or result < 0:
        raise DRCoordinationError(f"{field} must be finite and non-negative")
    return result


def coordinate_disaster_recovery(
    *,
    ledger: SQLiteDrillLedger,
    drill_id: str,
    tenant_ref: str,
    stream_ref: str,
    source_region: str,
    target_region: str,
    expected_state_digest: str,
    region_evidence: Sequence[Mapping[str, object]],
    replica_evidence: Sequence[Mapping[str, object]],
    required_replica_quorum: int,
    approvals: Sequence[Mapping[str, object]],
    operator_id: str,
    now: str,
    mode: str,
    verify_region: Callable[..., bool],
    verify_replica: Callable[..., bool],
    verify_approvals: Callable[..., bool],
    state_reader: Callable[..., str],
    failover_executor: Callable[..., Mapping[str, object]] | None = None,
    rto_target_seconds: float,
    rpo_target_seconds: float,
    trusted_now_epoch: int | None = None,
    region_evidence_max_age_seconds: int | None = None,
    allowed_clock_skew_seconds: int = 0,
    fencing_token_issuer: Callable[..., int] | None = None,
    verify_fencing_token: Callable[..., bool] | None = None,
    required_writer_targets: Sequence[str] | None = None,
    verify_writer_fencing_receipts: Callable[..., bool] | None = None,
) -> dict[str, object]:
    """Validate region/quorum evidence and either simulate or execute one failover.

    Actual failover requires distinct approvers, verified approval evidence,
    pre-state revalidation, and a separately deployed executor. Ambiguous
    outcomes remain locked as unknown and must not be automatically retried.
    """
    if mode not in {"simulation", "execute"}:
        raise DRCoordinationError("mode must be simulation or execute")
    if not all(isinstance(x, str) and x for x in
               (drill_id, tenant_ref, stream_ref, source_region, target_region,
                expected_state_digest, operator_id, now)):
        raise DRCoordinationError("coordination identifiers must be non-empty strings")
    if source_region == target_region:
        raise DRCoordinationError("source and target regions must differ")
    if not callable(verify_region) or not callable(verify_replica):
        raise DRCoordinationError("region and replica verifiers are required")
    if not callable(verify_approvals) or not callable(state_reader):
        raise DRCoordinationError("approval verifier and state reader are required")
    if mode == "execute" and not callable(failover_executor):
        raise DRCoordinationError("actual execution requires a failover executor")
    if trusted_now_epoch is None or region_evidence_max_age_seconds is None:
        raise DRCoordinationError("trusted time and maximum region-evidence age are required")
    if mode == "execute" and (not callable(fencing_token_issuer) or not callable(verify_fencing_token)):
        raise DRCoordinationError("actual execution requires fencing-token issuer and verifier")
    writer_targets: list[str] = []
    if mode == "execute":
        if not isinstance(required_writer_targets, Sequence) or isinstance(required_writer_targets, (str, bytes)):
            raise DRCoordinationError("execute mode requires an exact write-target inventory")
        if any(not isinstance(x, str) or not x for x in required_writer_targets):
            raise DRCoordinationError("write-target inventory contains invalid identities")
        writer_targets = sorted(required_writer_targets)
        if not writer_targets or len(set(writer_targets)) != len(writer_targets):
            raise DRCoordinationError("write-target inventory must be non-empty and unique")
        if not callable(verify_writer_fencing_receipts):
            raise DRCoordinationError("execute mode requires an authenticated writer-fencing receipt verifier")
    if isinstance(required_replica_quorum, bool) or not isinstance(required_replica_quorum, int) or required_replica_quorum < 1:
        raise DRCoordinationError("required replica quorum must be a positive integer")

    request = {
        "tenant_ref": tenant_ref, "stream_ref": stream_ref,
        "source_region": source_region, "target_region": target_region,
        "expected_state_digest": expected_state_digest,
        "required_replica_quorum": required_replica_quorum, "mode": mode,
        "required_writer_targets": writer_targets,
    }
    request_digest = _digest(request)
    if not ledger.claim_once(drill_id=drill_id, tenant_ref=tenant_ref,
        stream_ref=stream_ref, request_digest=request_digest, mode=mode, now=now):
        raise DRCoordinationError("duplicate drill or another active failover owns this stream")

    def transition(old: str, event: str, detail: Mapping[str, object],
                   *, release: bool = False) -> str:
        new = _TRANSITIONS[old][event]
        if not ledger.transition(drill_id=drill_id, expected_status=old,
            new_status=new, event={"event": event, **dict(detail)}, now=now,
            release_stream=release):
            raise DRCoordinationPending("drill ledger transition could not be committed")
        return new

    try:
        if not isinstance(region_evidence, Sequence) or isinstance(region_evidence, (str, bytes)):
            raise DRCoordinationError("region evidence must be a sequence")
        regions: dict[str, Mapping[str, object]] = {}
        for item in region_evidence:
            if not isinstance(item, Mapping):
                raise DRCoordinationError("malformed region evidence")
            region_id = item.get("region_id")
            if not isinstance(region_id, str) or not region_id or region_id in regions:
                raise DRCoordinationError("unknown or duplicate region identity")
            regions[region_id] = item
        if set(regions) != {source_region, target_region}:
            raise DRCoordinationError("region evidence must exactly cover source and target")
        for region_id, evidence in regions.items():
            try:
                accepted = verify_region(region_id=region_id, evidence=evidence,
                                         tenant_ref=tenant_ref, stream_ref=stream_ref)
            except Exception as exc:
                raise DRCoordinationPending("region health provider unavailable") from exc
            if accepted is not True:
                raise DRCoordinationError("region health evidence rejected")
            try:
                validate_fresh_region_evidence(
                    evidence, now_epoch=trusted_now_epoch,
                    max_age_seconds=region_evidence_max_age_seconds,
                    allowed_clock_skew_seconds=allowed_clock_skew_seconds,
                )
            except FencingError as exc:
                raise DRCoordinationError(f"region evidence freshness rejected: {exc}") from exc
        if regions[source_region].get("health") != "unavailable":
            raise DRCoordinationError("source region is not confirmed unavailable")
        if regions[target_region].get("health") != "healthy":
            raise DRCoordinationError("target region is not healthy")
        active_writers = regions[target_region].get("active_writer_regions")
        if active_writers != [source_region]:
            raise DRCoordinationError("split-brain or ambiguous writer ownership detected")

        if not isinstance(replica_evidence, Sequence) or isinstance(replica_evidence, (str, bytes)):
            raise DRCoordinationError("replica evidence must be a sequence")
        replicas: set[str] = set()
        for evidence in replica_evidence:
            if not isinstance(evidence, Mapping):
                raise DRCoordinationError("malformed replica evidence")
            replica_id = evidence.get("replica_id")
            if not isinstance(replica_id, str) or not replica_id or replica_id in replicas:
                raise DRCoordinationError("duplicate or malformed replica identity")
            if evidence.get("region_id") != target_region:
                raise DRCoordinationError("replica is not in the target region")
            if evidence.get("state_digest") != expected_state_digest:
                raise DRCoordinationError("replica state digest mismatch")
            try:
                accepted = verify_replica(replica_id=replica_id, evidence=evidence,
                    target_region=target_region, expected_state_digest=expected_state_digest)
            except Exception as exc:
                raise DRCoordinationPending("replica verification provider unavailable") from exc
            if accepted is not True:
                raise DRCoordinationError("replica evidence rejected")
            replicas.add(replica_id)
        if len(replicas) < required_replica_quorum:
            raise DRCoordinationError("target replica quorum not met")

        if mode == "simulation":
            transition("prepared", "simulate", {"request_digest": request_digest,
                "verified_replicas": sorted(replicas), "simulation_only": True},
                release=True)
            return {"status": "simulated", "drill_id": drill_id,
                    "request_digest": request_digest, "execution_performed": False,
                    "verified_replicas": sorted(replicas)}

        if not isinstance(approvals, Sequence) or isinstance(approvals, (str, bytes)):
            raise DRCoordinationError("approvals must be a sequence")
        approver_ids = [x.get("approver_id") for x in approvals if isinstance(x, Mapping)]
        if len(approver_ids) != len(approvals) or any(
            not isinstance(x, str) or not x for x in approver_ids
        ):
            raise DRCoordinationError("malformed approval records")
        if len(set(approver_ids)) != len(approver_ids) or operator_id in approver_ids or len(approver_ids) < 2:
            raise DRCoordinationError("failover requires at least two distinct non-operator approvers")
        try:
            approval_ok = verify_approvals(approvals=approvals, request=request,
                operator_id=operator_id, drill_id=drill_id)
        except Exception as exc:
            raise DRCoordinationPending("approval provider unavailable") from exc
        if approval_ok is not True:
            raise DRCoordinationError("failover approval evidence rejected")

        try:
            fencing_token = fencing_token_issuer(
                tenant_ref=tenant_ref, stream_ref=stream_ref, drill_id=drill_id,
                target_region=target_region,
            )
        except Exception as exc:
            raise DRCoordinationPending("fencing-token authority unavailable; failover not started") from exc
        if isinstance(fencing_token, bool) or not isinstance(fencing_token, int) or fencing_token <= 0:
            raise DRCoordinationError("fencing-token authority returned an invalid token")
        try:
            token_current = verify_fencing_token(
                tenant_ref=tenant_ref, stream_ref=stream_ref, token=fencing_token,
                drill_id=drill_id, target_region=target_region,
            )
        except Exception as exc:
            raise DRCoordinationPending("fencing-token status unavailable; failover not started") from exc
        if token_current is not True:
            raise DRCoordinationError("fencing token is stale before failover")

        transition("prepared", "start", {"operator_id": operator_id,
            "approver_ids": sorted(approver_ids), "request_digest": request_digest,
            "fencing_token": fencing_token})
        try:
            current_digest = state_reader(tenant_ref=tenant_ref, stream_ref=stream_ref)
        except Exception as exc:
            transition("executing", "unknown", {"reason": "pre-failover state reader unavailable"})
            raise DRCoordinationPending("pre-failover state is unknown; manual reconciliation required") from exc
        if current_digest != expected_state_digest:
            transition("executing", "quarantine", {"reason": "pre-failover state drift"})
            raise DRCoordinationError("pre-failover state drift; stream quarantined")

        try:
            token_current = verify_fencing_token(
                tenant_ref=tenant_ref, stream_ref=stream_ref, token=fencing_token,
                drill_id=drill_id, target_region=target_region,
            )
        except Exception as exc:
            transition("executing", "unknown", {"reason": "fencing-token status unavailable"})
            raise DRCoordinationPending("fencing-token status unknown; execution withheld") from exc
        if token_current is not True:
            transition("executing", "quarantine", {"reason": "fencing token superseded before executor"})
            raise DRCoordinationError("fencing token superseded; stream quarantined")

        try:
            result = failover_executor(tenant_ref=tenant_ref, stream_ref=stream_ref,
                source_region=source_region, target_region=target_region,
                expected_state_digest=expected_state_digest, fencing_token=fencing_token,
                idempotency_key="kee-m052-failover:" + drill_id)
        except Exception as exc:
            transition("executing", "unknown", {"reason": "executor outcome ambiguous"})
            raise DRCoordinationPending("failover outcome unknown; automatic retry prohibited") from exc
        if not isinstance(result, Mapping) or result.get("status") != "completed":
            transition("executing", "unknown", {"reason": "executor did not confirm completion"})
            raise DRCoordinationPending("failover outcome unknown; manual reconciliation required")
        writer_receipts = result.get("writer_fencing_receipts")
        if not isinstance(writer_receipts, Sequence) or isinstance(writer_receipts, (str, bytes)):
            transition("executing", "unknown", {"reason": "writer fencing receipts missing or malformed"})
            raise DRCoordinationPending("writer-side fencing receipts unavailable; reconciliation required")
        receipt_targets: list[str] = []
        for receipt in writer_receipts:
            if not isinstance(receipt, Mapping):
                transition("executing", "unknown", {"reason": "malformed writer fencing receipt"})
                raise DRCoordinationPending("malformed writer-fencing receipt; reconciliation required")
            writer_id = receipt.get("writer_id")
            if (not isinstance(writer_id, str) or not writer_id
                or receipt.get("tenant_ref") != tenant_ref
                or receipt.get("stream_ref") != stream_ref
                or receipt.get("drill_id") != drill_id
                or receipt.get("target_region") != target_region
                or receipt.get("fencing_token") != fencing_token):
                transition("executing", "unknown", {"reason": "writer fencing receipt scope mismatch"})
                raise DRCoordinationPending("writer-fencing receipt scope/token mismatch; reconciliation required")
            receipt_targets.append(writer_id)
        if sorted(receipt_targets) != writer_targets or len(set(receipt_targets)) != len(receipt_targets):
            transition("executing", "unknown", {"reason": "writer fencing receipt inventory mismatch"})
            raise DRCoordinationPending("writer-fencing receipt inventory incomplete or duplicated; reconciliation required")
        try:
            writer_fencing_verified = verify_writer_fencing_receipts(
                receipts=writer_receipts, required_writer_targets=writer_targets,
                tenant_ref=tenant_ref, stream_ref=stream_ref, drill_id=drill_id,
                target_region=target_region, fencing_token=fencing_token,
            )
        except Exception as exc:
            transition("executing", "unknown", {"reason": "writer receipt authentication unavailable"})
            raise DRCoordinationPending("writer receipt authentication unavailable; reconciliation required") from exc
        if writer_fencing_verified is not True:
            transition("executing", "unknown", {"reason": "writer receipt authentication rejected"})
            raise DRCoordinationPending("writer fencing could not be independently authenticated; reconciliation required")
        if result.get("pre_state_digest") != expected_state_digest:
            transition("executing", "unknown", {"reason": "executor pre-state mismatch"})
            raise DRCoordinationPending("executor state receipt mismatch; outcome unknown")
        post_digest = result.get("post_state_digest")
        outcome_ref = result.get("outcome_ref")
        if not isinstance(post_digest, str) or not post_digest or not isinstance(outcome_ref, str) or not outcome_ref:
            transition("executing", "unknown", {"reason": "incomplete executor receipt"})
            raise DRCoordinationPending("incomplete failover receipt; outcome unknown")
        try:
            observed = state_reader(tenant_ref=tenant_ref, stream_ref=stream_ref)
        except Exception as exc:
            transition("executing", "unknown", {"reason": "post-failover state unavailable"})
            raise DRCoordinationPending("post-failover state cannot be verified") from exc
        if observed != post_digest:
            transition("executing", "quarantine", {"reason": "post-failover state mismatch"})
            raise DRCoordinationError("post-failover state mismatch; stream quarantined")
        rto = _number(result.get("rto_seconds"), "rto_seconds")
        rpo = _number(result.get("rpo_seconds"), "rpo_seconds")
        rto_target = _number(rto_target_seconds, "rto_target_seconds")
        rpo_target = _number(rpo_target_seconds, "rpo_target_seconds")
        rto_breached, rpo_breached = rto > rto_target, rpo > rpo_target
        transition("executing", "complete", {"post_state_digest": post_digest,
            "outcome_ref": outcome_ref, "rto_seconds": rto, "rpo_seconds": rpo,
            "rto_breached": rto_breached, "rpo_breached": rpo_breached,
            "operational_slo_status": "breached" if rto_breached or rpo_breached else "met"},
            release=True)
        return {"status": "completed", "drill_id": drill_id,
            "execution_performed": True, "post_state_digest": post_digest,
            "outcome_ref": outcome_ref, "rto_seconds": rto, "rpo_seconds": rpo,
            "rto_breached": rto_breached, "rpo_breached": rpo_breached,
            "operational_slo_status": "breached" if rto_breached or rpo_breached else "met"}
    except (DRCoordinationError, DRCoordinationPending):
        current = ledger.get_drill(drill_id)
        if current and current["status"] == "prepared":
            ledger.transition(drill_id=drill_id, expected_status="prepared",
                new_status="failed", event={"event":"validation_rejected"},
                now=now, release_stream=True)
        elif current and current["status"] == "executing":
            ledger.transition(drill_id=drill_id, expected_status="executing",
                new_status="unknown", event={"event":"post-start_failure_requires_reconciliation"},
                now=now, release_stream=False)
        raise
    except Exception as exc:
        current = ledger.get_drill(drill_id)
        if current and current["status"] in {"prepared", "executing"}:
            ledger.transition(drill_id=drill_id, expected_status=str(current["status"]),
                new_status="unknown", event={"event":"unexpected_provider_failure"},
                now=now, release_stream=False)
        raise DRCoordinationPending("unexpected coordination failure; manual reconciliation required") from exc


__all__ = ["DRCoordinationError", "DRCoordinationPending",
           "SQLiteDrillLedger", "coordinate_disaster_recovery"]
