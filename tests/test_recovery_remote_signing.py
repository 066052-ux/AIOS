from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import sqlite3

import pytest

from aios_harness.recovery import (
    HMACSHA256RecordProtector,
    ReconciliationAttestation,
    ReconciliationDisposition,
    PreparedCallRecoveryRecord,
    PreparedCallState,
    RecoveryProtectionError,
    RecoveryStoreError,
    RecoveryTransitionError,
    RecoveryVersionConflict,
    SQLitePreparedCallRecoveryStore,
    StaticPreparedCallRecordKeyResolver,
)


KEY_ID = "kms:recovery:test-v1"
SIGNING_KEY = b"s" * 32


def _record(record_id: str = "prepared:remote-create") -> PreparedCallRecoveryRecord:
    now = datetime.now(timezone.utc).isoformat()
    binding = {
        "task_id": "task:1", "plan_id": "plan:1", "plan_version": 1,
        "step_id": "step:1", "actor_ref": "actor:1", "scope": "tenant:1",
        "tool_name": "crm", "tool_version": "v1", "action": "update",
        "resource_ref": "customer:1", "side_effect_class": "consequential",
        "arguments_digest": "a" * 64,
    }
    request_digest = hashlib.sha256(json.dumps(
        binding, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")).hexdigest()
    return PreparedCallRecoveryRecord(
        record_id=record_id, run_id="run:1", task_id="task:1",
        plan_id="plan:1", plan_version=1, step_id="step:1",
        actor_ref="actor:1", scope="tenant:1", tool_name="crm",
        tool_version="v1", action="update", resource_ref="customer:1",
        tool_spec_digest="c" * 64, argument_digest="a" * 64,
        idempotency_key_digest=None, side_effect_class="consequential",
        decision_ref="decision:1", decision_effect="require_approval",
        decision_reason_code="approval_required",
        decision_request_digest=request_digest, approval_ref=None,
        policy_version="policy:v1", state=PreparedCallState.PREPARED,
        version=1, created_at=now, updated_at=now,
    )


class _Signer:
    def __init__(self, store_ref=None, fail_at: int | None = None):
        self.store_ref = store_ref
        self.fail_at = fail_at
        self.calls: list[bytes] = []
        self.transaction_states: list[bool] = []

    def sign(self, key_id: str, canonical_payload: bytes) -> bytes:
        assert key_id == KEY_ID
        in_transaction = bool(
            self.store_ref is not None and self.store_ref._db.in_transaction
        )
        self.transaction_states.append(in_transaction)
        assert not in_transaction, "remote signer called inside SQLite transaction"
        self.calls.append(canonical_payload)
        if self.fail_at == len(self.calls):
            raise RuntimeError("simulated KMS signing failure")
        return hmac.new(SIGNING_KEY, canonical_payload, hashlib.sha256).digest()


class _Verifier:
    key_id = KEY_ID

    def __init__(self, store_ref=None, reject: bool = False):
        self.store_ref = store_ref
        self.reject = reject
        self.transaction_states: list[bool] = []

    def verify(self, canonical_payload: bytes, authenticator: bytes) -> bool:
        in_transaction = bool(
            self.store_ref is not None and self.store_ref._db.in_transaction
        )
        self.transaction_states.append(in_transaction)
        if self.reject:
            return False
        expected = hmac.new(SIGNING_KEY, canonical_payload, hashlib.sha256).digest()
        return hmac.compare_digest(expected, authenticator)


class _Resolver:
    def __init__(self, verifier: _Verifier, store_ref=None):
        self.verifier = verifier
        self.store_ref = store_ref
        self.calls = 0
        self.transaction_states: list[bool] = []

    def resolve_local(self, key_id: str) -> _Verifier:
        self.calls += 1
        in_transaction = bool(
            self.store_ref is not None and self.store_ref._db.in_transaction
        )
        self.transaction_states.append(in_transaction)
        assert not in_transaction, "local verifier resolution occurred inside SQLite transaction"
        if key_id != KEY_ID:
            raise KeyError(key_id)
        return self.verifier



class _TestReconciliationVerifier:
    def verify(self, attestation, record, *, now):
        return attestation.signature == b"test-reconciliation-signature"


def _to_unknown(store, record_id):
    waiting = store.transition(
        record_id, expected_version=1, new_state=PreparedCallState.AWAITING_APPROVAL,
        reason_code="approval_requested", approval_ref="approval:remote",
    )
    approved = store.transition(
        record_id, expected_version=waiting.version,
        new_state=PreparedCallState.APPROVED, reason_code="approved",
    )
    claimed = store.transition(
        record_id, expected_version=approved.version,
        new_state=PreparedCallState.EXECUTION_CLAIMED, reason_code="claimed",
    )
    return store.transition(
        record_id, expected_version=claimed.version,
        new_state=PreparedCallState.UNKNOWN, reason_code="uncertain",
    )


def _remote_attestation(record, *, attestation_id):
    issued = datetime.now(timezone.utc)
    return ReconciliationAttestation(
        attestation_id=attestation_id, record_id=record.record_id,
        expected_record_version=record.version, run_id=record.run_id,
        task_id=record.task_id, plan_id=record.plan_id, plan_version=record.plan_version,
        step_id=record.step_id, tenant_scope=record.scope, actor_ref=record.actor_ref,
        tool_name=record.tool_name, tool_version=record.tool_version, action=record.action,
        resource_ref=record.resource_ref, argument_digest=record.argument_digest,
        tool_spec_digest=record.tool_spec_digest, approval_ref=record.approval_ref,
        reconciler_principal_ref="principal:remote-reviewer",
        authorization_grant_ref="grant:remote-reconcile", evidence_refs=("evidence:remote:1",),
        evidence_manifest_digest="e" * 64,
        disposition=ReconciliationDisposition.EFFECT_CONFIRMED,
        finding_code="external_effect_confirmed", issued_at=issued.isoformat(),
        expires_at=(issued + timedelta(minutes=5)).isoformat(),
        issuer_key_id="test:reconciliation-issuer", signature=b"test-reconciliation-signature",
    )


def _open_store(tmp_path, name="remote-create.db", *, signer=None, verifier=None, reconciliation_verifier=None):
    db = SQLitePreparedCallRecoveryStore(
        str(tmp_path / name),
        protector=HMACSHA256RecordProtector(b"p" * 32),
        signer=signer,
        signing_key_id=KEY_ID if signer is not None else None,
        local_verifier_resolver=_Resolver(verifier) if signer is not None else None,
        reconciliation_verifier=reconciliation_verifier,
    )
    if signer is not None:
        signer.store_ref = db
        db._local_verifier_resolver.store_ref = db
        verifier.store_ref = db
    return db


def test_remote_signatures_are_prepared_outside_transaction_and_verified_inside(tmp_path):
    signer = _Signer()
    verifier = _Verifier()
    db = _open_store(tmp_path, signer=signer, verifier=verifier)
    try:
        record = _record()
        db.create(record)

        assert len(signer.calls) == 5
        assert signer.transaction_states == [False] * 5
        assert db._local_verifier_resolver.calls == 1
        assert db._local_verifier_resolver.transaction_states == [False]
        assert verifier.transaction_states == [True] * 5

        stored = db.get(record.record_id)
        assert stored == record
        events = db.list_events(record.record_id)
        assert len(events) == 1
        assert events[0]["event_type"] == "record.created"
        assert events[0]["event_id"] == 1
    finally:
        db.close()


def test_remote_signing_failure_leaves_no_partial_record_or_event(tmp_path):
    signer = _Signer(fail_at=3)
    verifier = _Verifier()
    db = _open_store(tmp_path, signer=signer, verifier=verifier)
    try:
        record = _record("prepared:signing-failure")
        with pytest.raises(RuntimeError, match="KMS signing failure"):
            db.create(record)

        assert db._db.execute(
            "SELECT 1 FROM prepared_call_recovery WHERE record_id = ?",
            (record.record_id,),
        ).fetchone() is None
        assert db._db.execute(
            "SELECT COUNT(*) FROM prepared_call_recovery_events"
        ).fetchone()[0] == 0
        assert db._db.execute(
            "SELECT high_water FROM prepared_call_recovery_event_id_allocator WHERE singleton = 1"
        ).fetchone()[0] == 1
        assert verifier.transaction_states == []
    finally:
        db.close()


def test_duplicate_create_consumes_signatures_but_does_not_reuse_bundle(tmp_path):
    signer = _Signer()
    verifier = _Verifier()
    db = _open_store(tmp_path, signer=signer, verifier=verifier)
    try:
        record = _record("prepared:duplicate")
        db.create(record)
        first_bundle_calls = len(signer.calls)

        with pytest.raises(RecoveryVersionConflict):
            db.create(record)

        assert len(signer.calls) == first_bundle_calls + 5
        assert db._db.execute(
            "SELECT COUNT(*) FROM prepared_call_recovery_events WHERE record_id = ?",
            (record.record_id,),
        ).fetchone()[0] == 1
        assert db._db.execute(
            "SELECT high_water FROM prepared_call_recovery_event_id_allocator WHERE singleton = 1"
        ).fetchone()[0] == 2
    finally:
        db.close()


def test_local_verification_failure_rolls_back_all_create_rows(tmp_path):
    signer = _Signer()
    verifier = _Verifier(reject=True)
    db = _open_store(tmp_path, signer=signer, verifier=verifier)
    try:
        record = _record("prepared:verification-failure")
        with pytest.raises(RecoveryProtectionError, match="local verification"):
            db.create(record)

        for table in (
            "prepared_call_recovery",
            "prepared_call_recovery_events",
            "prepared_call_recovery_legacy_anchors",
            "prepared_call_recovery_event_chain_heads",
            "prepared_call_recovery_event_id_heads",
        ):
            assert db._db.execute(
                f"SELECT COUNT(*) FROM {table}"
            ).fetchone()[0] == 0
        assert verifier.transaction_states == [True]
    finally:
        db.close()


def test_remote_signing_configuration_must_be_complete(tmp_path):
    with pytest.raises(RecoveryProtectionError, match="remote signing requires"):
        SQLitePreparedCallRecoveryStore(
            str(tmp_path / "incomplete.db"),
            protector=HMACSHA256RecordProtector(b"p" * 32),
            signer=_Signer(),
            signing_key_id=KEY_ID,
        )


def test_remote_created_record_can_be_reopened_with_verifier_only(tmp_path):
    signer = _Signer()
    verifier = _Verifier()
    db = _open_store(tmp_path, name="reopen.db", signer=signer, verifier=verifier)
    record = _record("prepared:verifier-only-reopen")
    db.create(record)
    db.close()

    read_verifier = _Verifier()
    read_resolver = _Resolver(read_verifier)
    reopened = SQLitePreparedCallRecoveryStore(
        str(tmp_path / "reopen.db"),
        protector=HMACSHA256RecordProtector(b"p" * 32),
        signing_key_id=KEY_ID,
        local_verifier_resolver=read_resolver,
    )
    read_verifier.store_ref = reopened
    read_resolver.store_ref = reopened
    try:
        assert reopened.get(record.record_id) == record
        assert read_resolver.calls == 5
        assert read_resolver.transaction_states == [False] * 5
    finally:
        reopened.close()


def test_local_verifier_configuration_rejects_missing_key_id(tmp_path):
    with pytest.raises(RecoveryProtectionError, match="both signing_key_id"):
        SQLitePreparedCallRecoveryStore(
            str(tmp_path / "missing-key-id.db"),
            protector=HMACSHA256RecordProtector(b"p" * 32),
            local_verifier_resolver=_Resolver(_Verifier()),
        )


def test_remote_transition_signs_outside_transaction_and_commits_snapshot_cas(tmp_path):
    signer = _Signer()
    verifier = _Verifier()
    db = _open_store(tmp_path, name="remote-transition.db", signer=signer, verifier=verifier)
    try:
        record = _record("prepared:remote-transition")
        db.create(record)
        signer.calls.clear()
        signer.transaction_states.clear()
        verifier.transaction_states.clear()
        db._local_verifier_resolver.calls = 0
        db._local_verifier_resolver.transaction_states.clear()

        updated = db.transition(
            record.record_id,
            expected_version=1,
            new_state=PreparedCallState.AWAITING_APPROVAL,
            reason_code="approval_requested",
            approval_ref="approval:remote-1",
        )
        assert updated.version == 2
        assert updated.state is PreparedCallState.AWAITING_APPROVAL
        assert len(signer.calls) == 4
        assert signer.transaction_states == [False] * 4
        assert db._local_verifier_resolver.calls == 1
        assert db._local_verifier_resolver.transaction_states == [False]
        assert verifier.transaction_states
        assert all(verifier.transaction_states)
        row = db._db.execute(
            "SELECT record_version, state, key_id FROM prepared_call_recovery WHERE record_id=?",
            (record.record_id,),
        ).fetchone()
        assert tuple(row) == (2, "awaiting_approval", KEY_ID)
        events = db._db.execute(
            "SELECT event_id, record_version, event_type FROM prepared_call_recovery_events "
            "WHERE record_id=? ORDER BY record_version", (record.record_id,)
        ).fetchall()
        assert [(x["record_version"], x["event_type"]) for x in events] == [
            (1, "record.created"), (2, "record.transitioned")
        ]
        assert db._db.execute(
            "SELECT last_record_version, key_id FROM prepared_call_recovery_event_chain_heads WHERE record_id=?",
            (record.record_id,),
        ).fetchone()["last_record_version"] == 2
        assert db._db.execute(
            "SELECT event_count FROM prepared_call_recovery_event_id_heads WHERE record_id=?",
            (record.record_id,),
        ).fetchone()["event_count"] == 2
    finally:
        db.close()


def test_remote_transition_signing_failure_preserves_prior_state_and_heads(tmp_path):
    signer = _Signer()
    verifier = _Verifier()
    db = _open_store(tmp_path, name="transition-sign-failure.db", signer=signer, verifier=verifier)
    try:
        record = _record("prepared:transition-sign-failure")
        db.create(record)
        signer.calls.clear()
        signer.transaction_states.clear()
        signer.fail_at = 2
        with pytest.raises(RuntimeError, match="KMS signing failure"):
            db.transition(
                record.record_id, expected_version=1,
                new_state=PreparedCallState.AWAITING_APPROVAL,
                reason_code="approval_requested", approval_ref="approval:fail",
            )
        row = db._db.execute(
            "SELECT record_version, state FROM prepared_call_recovery WHERE record_id=?",
            (record.record_id,),
        ).fetchone()
        assert tuple(row) == (1, "prepared")
        assert db._db.execute(
            "SELECT COUNT(*) FROM prepared_call_recovery_events WHERE record_id=?",
            (record.record_id,),
        ).fetchone()[0] == 1
        assert signer.transaction_states == [False, False]
        assert db._db.execute(
            "SELECT high_water FROM prepared_call_recovery_event_id_allocator WHERE singleton=1"
        ).fetchone()[0] == 2
    finally:
        db.close()


class _PlainHMACProtector:
    key_id = KEY_ID

    def protect(self, canonical_payload: bytes) -> bytes:
        return hmac.new(SIGNING_KEY, canonical_payload, hashlib.sha256).digest()

    def verify(self, canonical_payload: bytes, authenticator: bytes) -> bool:
        return hmac.compare_digest(self.protect(canonical_payload), authenticator)


class _MutatingSigner(_Signer):
    def __init__(self, callback):
        super().__init__()
        self.callback = callback
        self.did_mutate = False

    def sign(self, key_id: str, canonical_payload: bytes) -> bytes:
        result = super().sign(key_id, canonical_payload)
        if not self.did_mutate:
            self.did_mutate = True
            self.callback()
        return result


def test_remote_transition_discards_bundle_when_record_changes_during_signing(tmp_path):
    database = str(tmp_path / "transition-cas-race.db")
    verifier = _Verifier()
    signer = _Signer()
    primary = SQLitePreparedCallRecoveryStore(
        database,
        protector=HMACSHA256RecordProtector(b"p" * 32),
        signer=signer,
        signing_key_id=KEY_ID,
        local_verifier_resolver=_Resolver(verifier),
    )
    signer.store_ref = primary
    primary._local_verifier_resolver.store_ref = primary
    verifier.store_ref = primary
    secondary_signer = _Signer()
    secondary_verifier = _Verifier()
    secondary = _open_store(
        tmp_path, name="transition-cas-race.db",
        signer=secondary_signer, verifier=secondary_verifier,
    )
    try:
        record = _record("prepared:transition-cas-race")
        primary.create(record)

        def concurrent_transition():
            secondary.transition(
                record.record_id,
                expected_version=1,
                new_state=PreparedCallState.AWAITING_APPROVAL,
                reason_code="concurrent_approval",
                approval_ref="approval:concurrent",
            )

        racing_signer = _MutatingSigner(concurrent_transition)
        racing_signer.store_ref = primary
        primary._remote_signer = racing_signer
        racing_signer.calls.clear()
        racing_signer.transaction_states.clear()

        with pytest.raises(RecoveryVersionConflict, match="snapshot changed"):
            primary.transition(
                record.record_id,
                expected_version=1,
                new_state=PreparedCallState.AWAITING_APPROVAL,
                reason_code="stale_approval",
                approval_ref="approval:stale",
            )

        row = primary._db.execute(
            "SELECT record_version, state, payload_json FROM prepared_call_recovery WHERE record_id=?",
            (record.record_id,),
        ).fetchone()
        assert row["record_version"] == 2
        assert json.loads(row["payload_json"])["approval_ref"] == "approval:concurrent"
        assert racing_signer.transaction_states == [False] * 4
        assert secondary_signer.transaction_states == [False] * 4
        assert secondary_verifier.transaction_states
        assert all(secondary_verifier.transaction_states)
        assert primary._db.execute(
            "SELECT COUNT(*) FROM prepared_call_recovery_events WHERE record_id=?",
            (record.record_id,),
        ).fetchone()[0] == 2
        assert [
            x["event_id"] for x in primary._db.execute(
                "SELECT event_id FROM prepared_call_recovery_events WHERE record_id=? ORDER BY event_id",
                (record.record_id,),
            ).fetchall()
        ] == [1, 3]
        assert primary._db.execute(
            "SELECT high_water FROM prepared_call_recovery_event_id_allocator WHERE singleton=1"
        ).fetchone()[0] == 3
    finally:
        secondary.close()
        primary.close()


class _KeyedSigner:
    def __init__(self, protectors):
        self.protectors = protectors
        self.calls = []
        self.transaction_states = []
        self.store_ref = None

    def sign(self, key_id: str, canonical_payload: bytes) -> bytes:
        assert key_id in self.protectors
        in_transaction = bool(self.store_ref is not None and self.store_ref._db.in_transaction)
        self.transaction_states.append(in_transaction)
        assert not in_transaction
        self.calls.append((key_id, canonical_payload))
        return self.protectors[key_id].protect(canonical_payload)


class _KeyedLocalResolver:
    def __init__(self, verifiers):
        self.verifiers = verifiers
        self.calls = []
        self.transaction_states = []
        self.store_ref = None

    def resolve_local(self, key_id: str):
        in_transaction = bool(self.store_ref is not None and self.store_ref._db.in_transaction)
        self.transaction_states.append(in_transaction)
        assert not in_transaction
        self.calls.append(key_id)
        return self.verifiers[key_id]


def test_remote_transition_rotates_active_key_while_verifying_historical_keys(tmp_path):
    database = str(tmp_path / "remote-key-rotation.db")
    key_a = HMACSHA256RecordProtector(b"A" * 32, key_id="kms:recovery:A")
    key_b = HMACSHA256RecordProtector(b"B" * 32, key_id="kms:recovery:B")
    all_keys = {key_a.key_id: key_a, key_b.key_id: key_b}

    signer_a = _KeyedSigner(all_keys)
    resolver_a = _KeyedLocalResolver({key_a.key_id: key_a})
    store_a = SQLitePreparedCallRecoveryStore(
        database, protector=key_a, signer=signer_a, signing_key_id=key_a.key_id,
        local_verifier_resolver=resolver_a,
    )
    signer_a.store_ref = store_a
    resolver_a.store_ref = store_a
    record = _record("prepared:remote-key-rotation")
    store_a.create(record)
    store_a.close()

    signer_b = _KeyedSigner(all_keys)
    resolver_b = _KeyedLocalResolver(all_keys)
    store_b = SQLitePreparedCallRecoveryStore(
        database,
        protector=key_b,
        key_resolver=StaticPreparedCallRecordKeyResolver(all_keys),
        signer=signer_b,
        signing_key_id=key_b.key_id,
        local_verifier_resolver=resolver_b,
    )
    signer_b.store_ref = store_b
    resolver_b.store_ref = store_b
    try:
        updated = store_b.transition(
            record.record_id, expected_version=1,
            new_state=PreparedCallState.AWAITING_APPROVAL,
            reason_code="approval_requested", approval_ref="approval:key-rotation",
        )
        assert updated.version == 2
        assert signer_b.transaction_states == [False] * 4
        assert [key for key, _ in signer_b.calls] == [key_b.key_id] * 4
        assert set(resolver_b.calls) == {key_a.key_id, key_b.key_id}
        assert resolver_b.transaction_states == [False, False]

        event_keys = [
            row["key_id"] for row in store_b._db.execute(
                "SELECT key_id FROM prepared_call_recovery_events WHERE record_id=? ORDER BY record_version",
                (record.record_id,),
            ).fetchall()
        ]
        assert event_keys == [key_a.key_id, key_b.key_id]
        assert store_b._db.execute(
            "SELECT key_id FROM prepared_call_recovery_legacy_anchors WHERE record_id=?",
            (record.record_id,),
        ).fetchone()["key_id"] == key_a.key_id
        assert store_b._db.execute(
            "SELECT key_id FROM prepared_call_recovery_event_chain_heads WHERE record_id=?",
            (record.record_id,),
        ).fetchone()["key_id"] == key_b.key_id
        assert store_b._db.execute(
            "SELECT key_id FROM prepared_call_recovery_event_id_heads WHERE record_id=?",
            (record.record_id,),
        ).fetchone()["key_id"] == key_b.key_id

        assert store_b.get(record.record_id) == updated
    finally:
        store_b.close()


def test_remote_transition_fails_closed_when_historical_local_verifier_is_missing(tmp_path):
    database = str(tmp_path / "remote-missing-history-key.db")
    key_a = HMACSHA256RecordProtector(b"A" * 32, key_id="kms:recovery:A")
    key_b = HMACSHA256RecordProtector(b"B" * 32, key_id="kms:recovery:B")

    signer_a = _KeyedSigner({key_a.key_id: key_a})
    resolver_a = _KeyedLocalResolver({key_a.key_id: key_a})
    store_a = SQLitePreparedCallRecoveryStore(
        database, protector=key_a, signer=signer_a, signing_key_id=key_a.key_id,
        local_verifier_resolver=resolver_a,
    )
    signer_a.store_ref = store_a
    resolver_a.store_ref = store_a
    record = _record("prepared:remote-missing-history-key")
    store_a.create(record)
    store_a.close()

    signer_b = _KeyedSigner({key_b.key_id: key_b})
    resolver_b = _KeyedLocalResolver({key_b.key_id: key_b})
    store_b = SQLitePreparedCallRecoveryStore(
        database,
        protector=key_b,
        key_resolver=StaticPreparedCallRecordKeyResolver({
            key_a.key_id: key_a, key_b.key_id: key_b,
        }),
        signer=signer_b,
        signing_key_id=key_b.key_id,
        local_verifier_resolver=resolver_b,
    )
    signer_b.store_ref = store_b
    resolver_b.store_ref = store_b
    try:
        from aios_harness.recovery import RecoveryKeyUnavailable
        with pytest.raises(RecoveryKeyUnavailable, match="unavailable"):
            store_b.transition(
                record.record_id, expected_version=1,
                new_state=PreparedCallState.AWAITING_APPROVAL,
                reason_code="approval_requested", approval_ref="approval:missing-key",
            )
        assert signer_b.calls == []
        row = store_b._db.execute(
            "SELECT record_version, state FROM prepared_call_recovery WHERE record_id=?",
            (record.record_id,),
        ).fetchone()
        assert tuple(row) == (1, "prepared")
        assert store_b._db.execute(
            "SELECT COUNT(*) FROM prepared_call_recovery_events WHERE record_id=?",
            (record.record_id,),
        ).fetchone()[0] == 1
        assert store_b._db.execute(
            "SELECT high_water FROM prepared_call_recovery_event_id_allocator WHERE singleton=1"
        ).fetchone()[0] == 2
    finally:
        store_b.close()


def test_remote_signing_refuses_to_run_populated_schema_migrations(tmp_path):
    database = str(tmp_path / "remote-migration-guard.db")
    local = SQLitePreparedCallRecoveryStore(
        database, protector=HMACSHA256RecordProtector(b"legacy" * 6),
    )
    record = _record("prepared:remote-migration-guard")
    local.create(record)
    local.close()

    connection = sqlite3.connect(database)
    try:
        connection.execute("DROP TABLE prepared_call_recovery_event_id_allocator")
        connection.execute("PRAGMA user_version = 6")
        connection.commit()
    finally:
        connection.close()

    signer = _Signer()
    verifier = _Verifier()
    with pytest.raises(RecoveryStoreError, match="dedicated local migration workflow"):
        _open_store(tmp_path, name="remote-migration-guard.db", signer=signer, verifier=verifier)

    assert signer.calls == []
    assert verifier.transaction_states == []
    connection = sqlite3.connect(database)
    try:
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 6
        assert connection.execute(
            "SELECT COUNT(*) FROM prepared_call_recovery WHERE record_id=?",
            (record.record_id,),
        ).fetchone()[0] == 1
        assert connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' "
            "AND name='prepared_call_recovery_event_id_allocator'"
        ).fetchone() is None
    finally:
        connection.close()



def test_remote_reconciliation_signs_dedicated_event_and_rejects_cross_record_replay(tmp_path):
    signer = _Signer()
    verifier = _Verifier()
    db = _open_store(
        tmp_path, name="remote-reconcile.db", signer=signer, verifier=verifier,
        reconciliation_verifier=_TestReconciliationVerifier(),
    )
    try:
        first = _record("prepared:remote-reconcile-1")
        second = _record("prepared:remote-reconcile-2")
        db.create(first)
        db.create(second)
        first_unknown = _to_unknown(db, first.record_id)
        second_unknown = _to_unknown(db, second.record_id)
        attestation_id = "attestation:globally-unique:1"
        first_attestation = _remote_attestation(first_unknown, attestation_id=attestation_id)
        signer.calls.clear()
        signer.transaction_states.clear()
        reconciled = db.reconcile_unknown(
            first.record_id, expected_version=first_unknown.version,
            attestation=first_attestation,
        )
        assert reconciled.state is PreparedCallState.RECONCILED
        assert len(signer.calls) == 4
        assert signer.transaction_states == [False] * 4
        first_events = db.list_events(first.record_id)
        assert first_events[-1]["event_type"] == "record.reconciled"
        assert first_events[-1]["payload"]["attestation_id"] == attestation_id
        event_payload = first_events[-1]["payload"]
        assert event_payload["record_id"] == first.record_id
        assert event_payload["expected_record_version"] == first_unknown.version
        assert event_payload["approval_ref"] == first_unknown.approval_ref
        assert event_payload["issued_at"] == first_attestation.issued_at
        assert event_payload["expires_at"] == first_attestation.expires_at
        assert event_payload["run_id"] == first_unknown.run_id
        assert event_payload["evidence_refs"] == list(first_attestation.evidence_refs)
        assert event_payload["signature_b64"]
        assert event_payload["signature_digest"] == hashlib.sha256(first_attestation.signature).hexdigest()
        replay = _remote_attestation(second_unknown, attestation_id=attestation_id)
        allocator_before_replay = db._db.execute(
            "SELECT high_water FROM prepared_call_recovery_event_id_allocator WHERE singleton=1"
        ).fetchone()[0]
        with pytest.raises(RecoveryTransitionError, match="already been consumed"):
            db.reconcile_unknown(
                second.record_id, expected_version=second_unknown.version,
                attestation=replay,
            )
        assert db.get(second.record_id).state is PreparedCallState.UNKNOWN
        assert db.list_events(second.record_id)[-1]["event_type"] != "record.reconciled"
        allocator_after_replay = db._db.execute(
            "SELECT high_water FROM prepared_call_recovery_event_id_allocator WHERE singleton=1"
        ).fetchone()[0]
        assert allocator_after_replay == allocator_before_replay
    finally:
        db.close()



def test_remote_reconciliation_signing_failure_preserves_unknown_record_and_heads(tmp_path):
    signer = _Signer()
    verifier = _Verifier()
    db = _open_store(
        tmp_path, name="remote-reconcile-sign-failure.db", signer=signer,
        verifier=verifier, reconciliation_verifier=_TestReconciliationVerifier(),
    )
    try:
        record = _record("prepared:remote-reconcile-sign-failure")
        db.create(record)
        unknown = _to_unknown(db, record.record_id)
        before_events = db.list_events(record.record_id)
        before_chain = dict(db._db.execute(
            "SELECT * FROM prepared_call_recovery_event_chain_heads WHERE record_id=?",
            (record.record_id,),
        ).fetchone())
        before_identity = dict(db._db.execute(
            "SELECT * FROM prepared_call_recovery_event_id_heads WHERE record_id=?",
            (record.record_id,),
        ).fetchone())
        signer.calls.clear()
        signer.transaction_states.clear()
        signer.fail_at = 3

        with pytest.raises(RuntimeError, match="simulated KMS signing failure"):
            db.reconcile_unknown(
                record.record_id, expected_version=unknown.version,
                attestation=_remote_attestation(unknown, attestation_id="attestation:sign-failure"),
            )

        assert db.get(record.record_id).state is PreparedCallState.UNKNOWN
        assert db.get(record.record_id).version == unknown.version
        assert db.list_events(record.record_id) == before_events
        assert dict(db._db.execute(
            "SELECT * FROM prepared_call_recovery_event_chain_heads WHERE record_id=?",
            (record.record_id,),
        ).fetchone()) == before_chain
        assert dict(db._db.execute(
            "SELECT * FROM prepared_call_recovery_event_id_heads WHERE record_id=?",
            (record.record_id,),
        ).fetchone()) == before_identity
        assert signer.transaction_states == [False, False, False]
    finally:
        db.close()


def test_remote_reconciliation_discards_signed_bundle_when_snapshot_changes(tmp_path):
    database = str(tmp_path / "remote-reconcile-cas-race.db")
    primary_signer = _Signer()
    primary_verifier = _Verifier()
    reconciliation_verifier = _TestReconciliationVerifier()
    primary = _open_store(
        tmp_path, name="remote-reconcile-cas-race.db", signer=primary_signer,
        verifier=primary_verifier, reconciliation_verifier=reconciliation_verifier,
    )
    secondary_signer = _Signer()
    secondary_verifier = _Verifier()
    secondary = _open_store(
        tmp_path, name="remote-reconcile-cas-race.db", signer=secondary_signer,
        verifier=secondary_verifier, reconciliation_verifier=reconciliation_verifier,
    )
    try:
        record = _record("prepared:remote-reconcile-cas-race")
        primary.create(record)
        unknown = _to_unknown(primary, record.record_id)
        attestation = _remote_attestation(unknown, attestation_id="attestation:cas-race")

        def concurrent_reconciliation():
            secondary.reconcile_unknown(
                record.record_id, expected_version=unknown.version,
                attestation=attestation,
            )

        racing_signer = _MutatingSigner(concurrent_reconciliation)
        racing_signer.store_ref = primary
        primary._remote_signer = racing_signer
        racing_signer.calls.clear()
        racing_signer.transaction_states.clear()

        with pytest.raises(RecoveryVersionConflict, match="snapshot changed"):
            primary.reconcile_unknown(
                record.record_id, expected_version=unknown.version,
                attestation=attestation,
            )

        assert primary.get(record.record_id).state is PreparedCallState.RECONCILED
        events = primary.list_events(record.record_id)
        reconciliation_events = [x for x in events if x["event_type"] == "record.reconciled"]
        assert len(reconciliation_events) == 1
        assert reconciliation_events[0]["payload"]["attestation_id"] == attestation.attestation_id
        assert racing_signer.transaction_states == [False] * 4
    finally:
        secondary.close()
        primary.close()

def test_remote_reconciliation_history_can_be_verified_from_authenticated_local_event_chain(tmp_path):
    signer = _Signer()
    verifier = _Verifier()
    db = _open_store(
        tmp_path, name="remote-historical-reconcile.db",
        signer=signer, verifier=verifier,
        reconciliation_verifier=_TestReconciliationVerifier(),
    )

    class HistoricalVerifier:
        def __init__(self):
            self.received = None

        def verify_historical(self, attestation, current_record, audit_event, *, verified_at):
            self.received = (attestation, current_record, dict(audit_event), verified_at)
            return True

    try:
        record = _record("prepared:remote-historical-reconcile")
        db.create(record)
        unknown = _to_unknown(db, record.record_id)
        attestation = _remote_attestation(
            unknown, attestation_id="attestation:remote-historical",
        )
        reconciled = db.reconcile_unknown(
            record.record_id, expected_version=unknown.version,
            attestation=attestation,
        )
        historical = HistoricalVerifier()

        assert db.verify_historical_reconciliation(
            record.record_id, attestation_id=attestation.attestation_id,
            verifier=historical,
        ) is True
        received, current, event, verified_at = historical.received
        assert received == attestation
        assert current == reconciled
        assert event["event_type"] == "record.reconciled"
        assert event["payload"]["attestation_digest"] == hashlib.sha256(
            attestation.canonical_payload()
        ).hexdigest()
        assert verified_at.tzinfo is not None
        assert db.get(record.record_id) == reconciled
    finally:
        db.close()

