import sqlite3
from dataclasses import replace

import pytest

from kee.fencing_authority import (
    FencingAuthorityError, FencingAuthorityUnavailable, FencingScope, LeaseGrant, LeaseRequest,
    LeaseRevocation, LeaseValidation,
)
from kee.lease_evidence_journal import LeaseEvidenceJournalError, SQLiteLeaseEvidenceJournal
from kee.fencing_authority_adapter import (
    FencingAuthorityAdapterError, FencingAuthorityCoordinatorAdapter,
)
from kee.recovery_coordination import (
    DRCoordinationError, DRCoordinationPending, SQLiteDrillLedger, coordinate_disaster_recovery,
)
from kee.writer_fencing import SQLiteWriterFenceStore
from kee.writer_fencing_e2e import WriterFenceE2EAdapter

NOW_EPOCH = 1_798_272_000
TENANT = "tenant-authority-e2e"
STREAM = "stream-authority-e2e"
DIGEST = "a" * 64
SOURCE = "region-a"
TARGET = "region-b"
DRILL = "authority-drill"


class AuthorityModel:
    """Minimal single-process authority model for adapter integration tests."""

    def __init__(self):
        self.now = 100
        self.token = 0
        self.epoch = 0
        self.generation = 0
        self.current = None
        self.revoked = False
        self.unavailable = False
        self.requests = {}
        self.validation_count = 0
        self.revoke_on_validation = None

    def acquire_lease(self, request):
        if self.unavailable:
            raise TimeoutError("authority unavailable")
        key = (request.scope, request.idempotency_key)
        if key in self.requests:
            if self.requests[key][0] != request:
                raise FencingAuthorityError("idempotency conflict")
            return self.requests[key][1]
        if self.current and not self.revoked and self.now < self.current.expires_at_epoch:
            raise FencingAuthorityError("active lease exists")
        self.token += 1
        self.epoch += 1
        self.generation += 1
        grant = LeaseGrant(
            scope=request.scope, lease_id=f"lease-{self.token}",
            owner_id=request.owner_id, owner_region=request.owner_region,
            drill_id=request.drill_id, idempotency_key=request.idempotency_key,
            fencing_token=self.token, lease_epoch=self.epoch,
            owner_generation=self.generation, authority_term=1,
            issued_at_epoch=self.now, expires_at_epoch=self.now + request.ttl_seconds,
            proof=f"grant-proof-{self.token}",
        )
        self.current = grant
        self.revoked = False
        self.requests[key] = (request, grant)
        return grant

    def validate_lease(self, grant):
        if self.unavailable:
            raise TimeoutError("authority unavailable")
        self.validation_count += 1
        if self.revoke_on_validation == self.validation_count:
            self.revoked = True
        if self.current and self.current.lease_id == grant.lease_id:
            if self.revoked:
                reason = "revoked"
            elif self.now >= self.current.expires_at_epoch:
                reason = "expired"
            else:
                reason = "current"
        else:
            reason = "superseded"
        return LeaseValidation(
            is_current=reason == "current", checked_at_epoch=self.now,
            current_fencing_token=self.token,
            current_lease_id=self.current.lease_id if self.current else None,
            lease_epoch=self.epoch, authority_term=1, reason_code=reason,
            proof=f"validation-proof-{reason}",
        )

    def renew_lease(self, grant, *, idempotency_key, ttl_seconds):
        raise NotImplementedError

    def revoke_lease(self, grant, *, idempotency_key):
        if self.current and self.current.lease_id == grant.lease_id:
            self.revoked = True
            return LeaseRevocation(True, grant.lease_id, grant.fencing_token,
                self.now, 1, "revoke-proof")
        return LeaseRevocation(False, grant.lease_id, grant.fencing_token,
            self.now, 1, "not-revoked")


def previous_source_lease(authority, ttl=5):
    return authority.acquire_lease(LeaseRequest(
        scope=FencingScope(TENANT, STREAM, "database-writes"),
        owner_id="old-primary", owner_region=SOURCE,
        drill_id="initial-primary-lease", idempotency_key="initial-primary",
        ttl_seconds=ttl,
    ))


def build_coordinator_adapter(authority, previous):
    return FencingAuthorityCoordinatorAdapter(
        authority=authority, previous_owner_lease=previous,
        target_owner_id="new-primary", source_region=SOURCE,
        target_region=TARGET, fencing_domain="database-writes",
        lease_ttl_seconds=120,
    )


def run_failover(authority_adapter, stores, *, executor_override=None):
    writer_adapter = WriterFenceE2EAdapter(
        writer_stores=stores,
        issue_token=authority_adapter.issue_token,
        token_is_current=authority_adapter.verify_token,
        accepted_at="2026-12-26T00:00:00Z",
    )
    state = {"digest": DIGEST}
    selected_executor = executor_override or writer_adapter.execute

    def executor(**request):
        result = selected_executor(**request)
        if isinstance(result, dict) and result.get("status") == "completed":
            state["digest"] = result.get("post_state_digest", state["digest"])
        return result

    ledger = SQLiteDrillLedger(sqlite3.connect(":memory:", check_same_thread=False))
    result = coordinate_disaster_recovery(
        ledger=ledger, drill_id=DRILL, tenant_ref=TENANT, stream_ref=STREAM,
        source_region=SOURCE, target_region=TARGET,
        expected_state_digest=DIGEST,
        region_evidence=[
            {"region_id": SOURCE, "health": "unavailable",
             "observed_at_epoch": NOW_EPOCH - 5, "expires_at_epoch": NOW_EPOCH + 60},
            {"region_id": TARGET, "health": "healthy",
             "active_writer_regions": [SOURCE],
             "observed_at_epoch": NOW_EPOCH - 5, "expires_at_epoch": NOW_EPOCH + 60},
        ],
        replica_evidence=[
            {"replica_id": "replica-a", "region_id": TARGET, "state_digest": DIGEST},
            {"replica_id": "replica-b", "region_id": TARGET, "state_digest": DIGEST},
        ],
        required_replica_quorum=2,
        approvals=[{"approver_id": "approver-a"}, {"approver_id": "approver-b"}],
        operator_id="operator-1", now="2026-12-26T00:00:00Z", mode="execute",
        verify_region=lambda **kw: True, verify_replica=lambda **kw: True,
        verify_approvals=lambda **kw: True,
        state_reader=lambda **kw: state["digest"],
        failover_executor=executor,
        rto_target_seconds=30, rpo_target_seconds=10,
        trusted_now_epoch=NOW_EPOCH, region_evidence_max_age_seconds=30,
        allowed_clock_skew_seconds=2,
        fencing_token_issuer=authority_adapter.issue_token,
        verify_fencing_token=authority_adapter.verify_token,
        required_writer_targets=sorted(stores),
        verify_writer_fencing_receipts=writer_adapter.verify_receipts,
    )
    return result, ledger, writer_adapter


def make_stores():
    return {
        writer: SQLiteWriterFenceStore(sqlite3.connect(":memory:", check_same_thread=False))
        for writer in ("writer-a", "writer-b")
    }


def test_coordinator_uses_authority_handoff_and_fences_all_writers():
    authority = AuthorityModel()
    previous = previous_source_lease(authority)
    authority.now = 106  # source lease has expired according to authority time
    adapter = build_coordinator_adapter(authority, previous)
    stores = make_stores()
    for writer, store in stores.items():
        assert store.advance(tenant_ref=TENANT, stream_ref=STREAM, writer_id=writer,
            fencing_token=1, drill_id="old-primary", accepted_at="before")

    result, ledger, _ = run_failover(adapter, stores)
    assert result["status"] == "completed"
    assert adapter.successor_lease is not None
    assert adapter.successor_lease.fencing_token == 2
    assert adapter.successor_lease.owner_region == TARGET
    assert ledger.get_drill(DRILL)["status"] == "completed"
    for writer, store in stores.items():
        assert store.authorize_write(tenant_ref=TENANT, stream_ref=STREAM,
            writer_id=writer, fencing_token=2, drill_id=DRILL)
        assert not store.authorize_write(tenant_ref=TENANT, stream_ref=STREAM,
            writer_id=writer, fencing_token=1, drill_id="old-primary")


def test_current_source_lease_blocks_target_token_issuance():
    authority = AuthorityModel()
    previous = previous_source_lease(authority, ttl=120)
    adapter = build_coordinator_adapter(authority, previous)
    stores = make_stores()
    ledger = SQLiteDrillLedger(sqlite3.connect(":memory:", check_same_thread=False))
    with pytest.raises(DRCoordinationPending, match="fencing-token authority unavailable"):
        run_failover(adapter, stores)
    assert adapter.successor_lease is None
    assert all(store.highest_token(tenant_ref=TENANT, stream_ref=STREAM,
        writer_id=writer) == 0 for writer, store in stores.items())


def test_authority_outage_cannot_be_treated_as_expired_source_lease():
    authority = AuthorityModel()
    previous = previous_source_lease(authority)
    authority.now = 106
    authority.unavailable = True
    adapter = build_coordinator_adapter(authority, previous)
    with pytest.raises(DRCoordinationPending, match="fencing-token authority unavailable"):
        run_failover(adapter, make_stores())
    assert adapter.successor_lease is None


def test_previous_lease_scope_and_source_region_are_bound():
    authority = AuthorityModel()
    previous = previous_source_lease(authority)
    with pytest.raises(FencingAuthorityAdapterError, match="source region"):
        FencingAuthorityCoordinatorAdapter(
            authority=authority, previous_owner_lease=previous,
            target_owner_id="new-primary", source_region="wrong-region",
            target_region=TARGET, fencing_domain="database-writes",
            lease_ttl_seconds=120,
        )


def test_authority_successor_lease_is_rechecked_before_executor():
    authority = AuthorityModel()
    previous = previous_source_lease(authority)
    authority.now = 106
    adapter = build_coordinator_adapter(authority, previous)
    stores = make_stores()
    authority.revoke_on_validation = 4
    calls = {"count": 0}

    def forbidden_executor(**kwargs):
        calls["count"] += 1
        raise AssertionError("executor must not run after successor lease revocation")

    with pytest.raises(DRCoordinationError, match="fencing token superseded"):
        run_failover(adapter, stores, executor_override=forbidden_executor)
    assert calls["count"] == 0



def _authority_with_expired_previous(journal=None):
    authority = AuthorityModel()
    previous = previous_source_lease(authority)
    authority.now = 106
    adapter = build_coordinator_adapter(authority, previous)
    if journal is not None:
        adapter = FencingAuthorityCoordinatorAdapter(
            authority=authority, previous_owner_lease=previous,
            target_owner_id="new-primary", source_region=SOURCE,
            target_region=TARGET, fencing_domain="database-writes",
            lease_ttl_seconds=120, evidence_journal=journal,
        )
    return authority, previous, adapter


def _issue_handoff(adapter):
    return adapter.issue_token(
        tenant_ref=TENANT, stream_ref=STREAM, drill_id=DRILL,
        target_region=TARGET,
    )


def test_lease_evidence_journal_persists_and_recovers_after_adapter_restart(tmp_path):
    path = tmp_path / "lease-evidence.sqlite"
    connection = sqlite3.connect(path)
    journal = SQLiteLeaseEvidenceJournal(connection)
    authority, previous, first_adapter = _authority_with_expired_previous(journal)
    first_token = _issue_handoff(first_adapter)
    assert first_token == 2
    assert journal.event_count() == 1
    assert journal.verify_chain()
    connection.close()

    restarted_journal = SQLiteLeaseEvidenceJournal(sqlite3.connect(path))
    restarted_adapter = FencingAuthorityCoordinatorAdapter(
        authority=authority, previous_owner_lease=previous,
        target_owner_id="new-primary", source_region=SOURCE,
        target_region=TARGET, fencing_domain="database-writes",
        lease_ttl_seconds=120, evidence_journal=restarted_journal,
    )
    recovered_token = _issue_handoff(restarted_adapter)
    assert recovered_token == first_token
    assert restarted_adapter.successor_lease == first_adapter.successor_lease
    assert authority.token == 2  # recovery did not issue a second token
    assert restarted_journal.event_count() == 1
    assert restarted_journal.verify_chain()


def test_lease_evidence_journal_handoff_write_is_idempotent_and_conflict_safe():
    journal = SQLiteLeaseEvidenceJournal(sqlite3.connect(":memory:"))
    authority, previous, adapter = _authority_with_expired_previous(journal)
    assert _issue_handoff(adapter) == 2
    loaded = journal.load_handoff(scope=previous.scope, drill_id=DRILL)
    assert loaded is not None
    old_grant, old_status, new_grant, new_status = loaded
    event_id = journal.record_handoff(
        previous_grant=old_grant, previous_validation=old_status,
        successor_grant=new_grant, successor_validation=new_status,
    )
    assert event_id == journal.event_id_for(previous.scope, DRILL)
    assert journal.event_count() == 1

    altered_grant = replace(new_grant, proof="different-provider-proof")
    with pytest.raises(LeaseEvidenceJournalError, match="conflicting lease evidence"):
        journal.record_handoff(
            previous_grant=old_grant, previous_validation=old_status,
            successor_grant=altered_grant, successor_validation=new_status,
        )
    assert journal.event_count() == 1
    assert journal.verify_chain()


def test_lease_evidence_journal_rejects_sql_update_and_delete():
    journal = SQLiteLeaseEvidenceJournal(sqlite3.connect(":memory:"))
    authority, previous, adapter = _authority_with_expired_previous(journal)
    _issue_handoff(adapter)
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        journal.connection.execute(
            "UPDATE lease_evidence_events SET payload_json='{}' WHERE sequence=1"
        )
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        journal.connection.execute(
            "DELETE FROM lease_evidence_events WHERE sequence=1"
        )
    assert journal.verify_chain()


def test_lease_evidence_journal_outage_fails_closed_before_token_issue():
    connection = sqlite3.connect(":memory:")
    journal = SQLiteLeaseEvidenceJournal(connection)
    authority, previous, adapter = _authority_with_expired_previous(journal)
    connection.close()
    with pytest.raises(FencingAuthorityUnavailable, match="evidence is unavailable"):
        _issue_handoff(adapter)
    assert authority.token == previous.fencing_token
    assert adapter.successor_lease is None



def test_lease_evidence_journal_rejects_non_monotonic_handoff_directly():
    journal = SQLiteLeaseEvidenceJournal(sqlite3.connect(":memory:"))
    authority, previous, adapter = _authority_with_expired_previous(journal)
    _issue_handoff(adapter)
    old_grant, old_status, new_grant, new_status = journal.load_handoff(
        scope=previous.scope, drill_id=DRILL
    )
    invalid_successor = replace(
        new_grant, fencing_token=previous.fencing_token,
        lease_epoch=previous.lease_epoch,
        owner_generation=previous.owner_generation,
    )
    invalid_status = replace(
        new_status, current_fencing_token=invalid_successor.fencing_token,
        lease_epoch=invalid_successor.lease_epoch,
        current_lease_id=invalid_successor.lease_id,
    )
    with pytest.raises(LeaseEvidenceJournalError, match="handoff evidence is not valid"):
        journal.record_handoff(
            previous_grant=old_grant, previous_validation=old_status,
            successor_grant=invalid_successor, successor_validation=invalid_status,
        )
    assert journal.event_count() == 1
