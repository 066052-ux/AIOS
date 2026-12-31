import base64
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import hashlib
import json

import pytest

from aios_harness.recovery import (
    ReconciliationAttestation,
    ReconciliationDisposition,
)


def _attestation(**updates):
    issued = datetime.now(timezone.utc)
    values = {
        "attestation_id": "attestation:1",
        "record_id": "recovery:1",
        "expected_record_version": 7,
        "run_id": "run:1",
        "task_id": "task:1",
        "plan_id": "plan:1",
        "plan_version": 2,
        "step_id": "step:1",
        "tenant_scope": "tenant:1",
        "actor_ref": "actor:1",
        "tool_name": "crm",
        "tool_version": "v1",
        "action": "update",
        "resource_ref": "customer:1",
        "argument_digest": "a" * 64,
        "tool_spec_digest": "b" * 64,
        "approval_ref": "approval:1",
        "reconciler_principal_ref": "principal:1",
        "authorization_grant_ref": "grant:1",
        "evidence_refs": ("crm-event:version:4",),
        "evidence_manifest_digest": "c" * 64,
        "disposition": ReconciliationDisposition.EFFECT_CONFIRMED,
        "finding_code": "external_effect_verified",
        "issued_at": issued.isoformat(),
        "expires_at": (issued + timedelta(minutes=5)).isoformat(),
        "issuer_key_id": "kms:reconciliation:v1",
        "signature": b"signature",
    }
    values.update(updates)
    return ReconciliationAttestation(**values)


def test_attestation_canonical_payload_is_deterministic_and_excludes_signature():
    first = _attestation()
    second = replace(first, signature=b"different-signature")

    assert first.canonical_payload() == second.canonical_payload()
    claims = json.loads(first.canonical_payload())
    assert claims["disposition"] == "effect_confirmed"
    assert claims["evidence_refs"] == ["crm-event:version:4"]
    assert "signature" not in claims


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("expected_record_version", True),
        ("plan_version", 0),
        ("argument_digest", "not-a-digest"),
        ("tool_spec_digest", "A" * 64),
        ("evidence_manifest_digest", "d" * 63),
        ("evidence_refs", ()),
        ("evidence_refs", ("same", "same")),
        ("disposition", "effect_confirmed"),
        ("signature", b""),
    ],
)
def test_attestation_rejects_invalid_claim_shapes(field, value):
    with pytest.raises(ValueError):
        _attestation(**{field: value})


def test_attestation_rejects_expiry_before_issue_time():
    issued = datetime.now(timezone.utc)
    with pytest.raises(ValueError, match="expires_at"):
        _attestation(
            issued_at=issued.isoformat(),
            expires_at=(issued - timedelta(seconds=1)).isoformat(),
        )


def test_attestation_binds_version_and_evidence_manifest_in_signed_payload():
    original = _attestation()
    changed_version = replace(original, expected_record_version=8)
    changed_manifest = replace(original, evidence_manifest_digest="e" * 64)

    assert original.canonical_payload() != changed_version.canonical_payload()
    assert original.canonical_payload() != changed_manifest.canonical_payload()


# The verifier below is deliberately test-only. Production hosts must supply a
# verifier backed by their issuer, authorization, and evidence trust services.
class _AcceptTestAttestation:
    def verify(self, attestation, record, *, now):
        return attestation.signature == b"test-only-signature"


def _recovery_record():
    from aios_harness.recovery import PreparedCallRecoveryRecord, PreparedCallState
    binding = {
        "task_id": "task:1", "plan_id": "plan:1", "plan_version": 1,
        "step_id": "step:1", "actor_ref": "actor:1", "scope": "tenant:1",
        "tool_name": "crm", "tool_version": "v1", "action": "update",
        "resource_ref": "customer:1", "side_effect_class": "consequential",
        "arguments_digest": "a" * 64,
    }
    digest = hashlib.sha256(json.dumps(binding, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    now = datetime.now(timezone.utc).isoformat()
    return PreparedCallRecoveryRecord(
        record_id="recovery:1", run_id="run:1", task_id="task:1", plan_id="plan:1",
        plan_version=1, step_id="step:1", actor_ref="actor:1", scope="tenant:1",
        tool_name="crm", tool_version="v1", action="update", resource_ref="customer:1",
        tool_spec_digest="b" * 64, argument_digest="a" * 64,
        idempotency_key_digest=None, side_effect_class="consequential",
        decision_ref="decision:1", decision_effect="require_approval",
        decision_reason_code="approval_required", decision_request_digest=digest,
        approval_ref=None, policy_version="policy:v1", state=PreparedCallState.PREPARED,
        version=1, created_at=now, updated_at=now,
    )


def _matching_attestation(record, **updates):
    issued = datetime.now(timezone.utc)
    values = {
        "attestation_id": "attestation:runtime:1", "record_id": record.record_id,
        "expected_record_version": record.version, "run_id": record.run_id,
        "task_id": record.task_id, "plan_id": record.plan_id,
        "plan_version": record.plan_version, "step_id": record.step_id,
        "tenant_scope": record.scope, "actor_ref": record.actor_ref,
        "tool_name": record.tool_name, "tool_version": record.tool_version,
        "action": record.action, "resource_ref": record.resource_ref,
        "argument_digest": record.argument_digest, "tool_spec_digest": record.tool_spec_digest,
        "approval_ref": record.approval_ref or "approval:1",
        "reconciler_principal_ref": "principal:reviewer:1",
        "authorization_grant_ref": "grant:reconcile:1",
        "evidence_refs": ("evidence:crm:1",), "evidence_manifest_digest": "c" * 64,
        "disposition": ReconciliationDisposition.EFFECT_CONFIRMED,
        "finding_code": "external_effect_confirmed", "issued_at": issued.isoformat(),
        "expires_at": (issued + timedelta(minutes=5)).isoformat(),
        "issuer_key_id": "test:issuer:v1", "signature": b"test-only-signature",
    }
    values.update(updates)
    return _attestation(**values)


def test_generic_transition_cannot_enter_reconciled_and_does_not_reserve_event_id(tmp_path):
    import sqlite3
    from aios_harness.recovery import (
        HMACSHA256RecordProtector, PreparedCallState, RecoveryTransitionError,
        SQLitePreparedCallRecoveryStore,
    )
    path = str(tmp_path / "generic-reconcile.db")
    with SQLitePreparedCallRecoveryStore(path, protector=HMACSHA256RecordProtector(b"r" * 32)) as db:
        item = _recovery_record()
        db.create(item)
        waiting = db.transition(item.record_id, expected_version=1,
            new_state=PreparedCallState.AWAITING_APPROVAL, reason_code="approval_requested", approval_ref="approval:1")
        approved = db.transition(item.record_id, expected_version=waiting.version,
            new_state=PreparedCallState.APPROVED, reason_code="approved")
        claimed = db.transition(item.record_id, expected_version=approved.version,
            new_state=PreparedCallState.EXECUTION_CLAIMED, reason_code="claimed")
        unknown = db.transition(item.record_id, expected_version=claimed.version,
            new_state=PreparedCallState.UNKNOWN, reason_code="uncertain")
        before = sqlite3.connect(path).execute(
            "SELECT high_water FROM prepared_call_recovery_event_id_allocator WHERE singleton=1").fetchone()[0]
        with pytest.raises(RecoveryTransitionError, match="reconcile_unknown"):
            db.transition(item.record_id, expected_version=unknown.version,
                new_state=PreparedCallState.RECONCILED, reason_code="bypass")
        after = sqlite3.connect(path).execute(
            "SELECT high_water FROM prepared_call_recovery_event_id_allocator WHERE singleton=1").fetchone()[0]
        assert after == before


def test_reconcile_unknown_requires_host_verifier_and_commits_attested_event_atomically(tmp_path):
    from aios_harness.recovery import (
        HMACSHA256RecordProtector, PreparedCallState, RecoveryProtectionError,
        SQLitePreparedCallRecoveryStore,
    )
    path = str(tmp_path / "attested-reconcile.db")
    protector = HMACSHA256RecordProtector(b"s" * 32)
    with SQLitePreparedCallRecoveryStore(path, protector=protector) as unconfigured:
        item = _recovery_record()
        unconfigured.create(item)
        waiting = unconfigured.transition(item.record_id, expected_version=1,
            new_state=PreparedCallState.AWAITING_APPROVAL, reason_code="approval_requested", approval_ref="approval:1")
        approved = unconfigured.transition(item.record_id, expected_version=waiting.version,
            new_state=PreparedCallState.APPROVED, reason_code="approved")
        claimed = unconfigured.transition(item.record_id, expected_version=approved.version,
            new_state=PreparedCallState.EXECUTION_CLAIMED, reason_code="claimed")
        unknown = unconfigured.transition(item.record_id, expected_version=claimed.version,
            new_state=PreparedCallState.UNKNOWN, reason_code="uncertain")
        with pytest.raises(RecoveryProtectionError, match="not configured"):
            unconfigured.reconcile_unknown(item.record_id, expected_version=unknown.version,
                attestation=_matching_attestation(replace(unknown, approval_ref="approval:1")))
    with SQLitePreparedCallRecoveryStore(path, protector=protector,
            reconciliation_verifier=_AcceptTestAttestation()) as db:
        unknown = db.get(item.record_id)
        attestation = _matching_attestation(unknown)
        reconciled = db.reconcile_unknown(item.record_id, expected_version=unknown.version,
            attestation=attestation)
        assert reconciled.state is PreparedCallState.RECONCILED
        events = db.list_events(item.record_id)
        assert events[-1]["event_type"] == "record.reconciled"
        assert events[-1]["payload"]["attestation_id"] == attestation.attestation_id
        event_payload = events[-1]["payload"]
        assert {
            key: event_payload[key]
            for key in json.loads(attestation.canonical_payload())
        } == json.loads(attestation.canonical_payload())
        assert event_payload["signature_b64"] == base64.b64encode(
            attestation.signature
        ).decode("ascii")
        assert event_payload["signature_digest"] == __import__("hashlib").sha256(
            attestation.signature
        ).hexdigest()
        assert event_payload["attestation_digest"] == __import__("hashlib").sha256(
            attestation.canonical_payload()
        ).hexdigest()
        restored = ReconciliationAttestation.from_event_payload(event_payload)
        assert restored == attestation
        assert restored.canonical_payload() == attestation.canonical_payload()
        tampered_payload = dict(event_payload)
        tampered_payload["signature_digest"] = "0" * 64
        with pytest.raises(ValueError, match="integrity check failed"):
            ReconciliationAttestation.from_event_payload(tampered_payload)
        tampered_payload = dict(event_payload)
        tampered_payload["attestation_digest"] = "0" * 64
        with pytest.raises(ValueError, match="integrity check failed"):
            ReconciliationAttestation.from_event_payload(tampered_payload)
        assert db.get(item.record_id) == reconciled


def test_reconcile_unknown_rejects_unverified_and_expired_attestations(tmp_path):
    from aios_harness.recovery import (
        HMACSHA256RecordProtector, PreparedCallState, RecoveryProtectionError,
        SQLitePreparedCallRecoveryStore,
    )
    protector = HMACSHA256RecordProtector(b"t" * 32)
    with SQLitePreparedCallRecoveryStore(str(tmp_path / "reject.db"), protector=protector,
            reconciliation_verifier=_AcceptTestAttestation()) as db:
        item = _recovery_record()
        db.create(item)
        waiting = db.transition(item.record_id, expected_version=1,
            new_state=PreparedCallState.AWAITING_APPROVAL, reason_code="approval_requested", approval_ref="approval:1")
        approved = db.transition(item.record_id, expected_version=waiting.version,
            new_state=PreparedCallState.APPROVED, reason_code="approved")
        claimed = db.transition(item.record_id, expected_version=approved.version,
            new_state=PreparedCallState.EXECUTION_CLAIMED, reason_code="claimed")
        unknown = db.transition(item.record_id, expected_version=claimed.version,
            new_state=PreparedCallState.UNKNOWN, reason_code="uncertain")
        allocator_before = db._db.execute(
            "SELECT high_water FROM prepared_call_recovery_event_id_allocator WHERE singleton=1"
        ).fetchone()[0]
        bad_signature = _matching_attestation(unknown, signature=b"not-trusted")
        with pytest.raises(RecoveryProtectionError, match="not verified"):
            db.reconcile_unknown(item.record_id, expected_version=unknown.version, attestation=bad_signature)
        expired = _matching_attestation(unknown,
            issued_at=(datetime.now(timezone.utc)-timedelta(minutes=10)).isoformat(),
            expires_at=(datetime.now(timezone.utc)-timedelta(minutes=1)).isoformat())
        with pytest.raises(RecoveryProtectionError, match="not currently valid"):
            db.reconcile_unknown(item.record_id, expected_version=unknown.version, attestation=expired)
        assert db.get(item.record_id).state is PreparedCallState.UNKNOWN
        allocator_after = db._db.execute(
            "SELECT high_water FROM prepared_call_recovery_event_id_allocator WHERE singleton=1"
        ).fetchone()[0]
        assert allocator_after == allocator_before

def test_historical_reconciliation_verification_uses_authenticated_event_and_fails_closed(tmp_path):
    from aios_harness.recovery import (
        HMACSHA256RecordProtector,
        PreparedCallState,
        RecoveryProtectionError,
        SQLitePreparedCallRecoveryStore,
    )

    path = str(tmp_path / "historical-attestation.db")
    protector = HMACSHA256RecordProtector(b"h" * 32)
    with SQLitePreparedCallRecoveryStore(
        path, protector=protector,
        reconciliation_verifier=_AcceptTestAttestation(),
    ) as store:
        item = _recovery_record()
        store.create(item)
        waiting = store.transition(
            item.record_id, expected_version=1,
            new_state=PreparedCallState.AWAITING_APPROVAL,
            reason_code="approval_requested", approval_ref="approval:1",
        )
        approved = store.transition(
            item.record_id, expected_version=waiting.version,
            new_state=PreparedCallState.APPROVED, reason_code="approved",
        )
        claimed = store.transition(
            item.record_id, expected_version=approved.version,
            new_state=PreparedCallState.EXECUTION_CLAIMED, reason_code="claimed",
        )
        unknown = store.transition(
            item.record_id, expected_version=claimed.version,
            new_state=PreparedCallState.UNKNOWN, reason_code="uncertain",
        )
        attestation = _matching_attestation(unknown)
        reconciled = store.reconcile_unknown(
            item.record_id, expected_version=unknown.version,
            attestation=attestation,
        )
        events_before = store.list_events(item.record_id)

        class HistoricalVerifier:
            def __init__(self, result):
                self.result = result
                self.calls = []

            def verify_historical(self, received, current, event, *, verified_at):
                self.calls.append((received, current, dict(event), verified_at))
                return self.result

        rejected = HistoricalVerifier(1)
        with pytest.raises(RecoveryProtectionError, match="not verified"):
            store.verify_historical_reconciliation(
                item.record_id, attestation_id=attestation.attestation_id,
                verifier=rejected,
            )
        assert len(rejected.calls) == 1
        received, current, event, verified_at = rejected.calls[0]
        assert received == attestation
        assert current == reconciled
        assert event["event_type"] == "record.reconciled"
        assert event["record_version"] == reconciled.version
        assert event["payload"]["expected_record_version"] == unknown.version
        assert verified_at.tzinfo is not None
        assert verified_at.utcoffset().total_seconds() == 0

        rejected_false = HistoricalVerifier(False)
        with pytest.raises(RecoveryProtectionError, match="not verified"):
            store.verify_historical_reconciliation(
                item.record_id, attestation_id=attestation.attestation_id,
                verifier=rejected_false,
            )

        class RaisingHistoricalVerifier:
            def verify_historical(self, received, current, event, *, verified_at):
                raise RuntimeError("temporal registry unavailable")

        with pytest.raises(RecoveryProtectionError, match="verifier failed"):
            store.verify_historical_reconciliation(
                item.record_id, attestation_id=attestation.attestation_id,
                verifier=RaisingHistoricalVerifier(),
            )

        with pytest.raises(ValueError, match="timezone-aware"):
            store.verify_historical_reconciliation(
                item.record_id, attestation_id=attestation.attestation_id,
                verifier=HistoricalVerifier(True),
                verified_at=datetime(2026, 1, 1),
            )
        with pytest.raises(ValueError, match="timezone-aware"):
            store.verify_historical_reconciliation(
                item.record_id, attestation_id=attestation.attestation_id,
                verifier=HistoricalVerifier(True),
                verified_at=0,
            )

        accepted = HistoricalVerifier(True)
        assert store.verify_historical_reconciliation(
            item.record_id, attestation_id=attestation.attestation_id,
            verifier=accepted,
        ) is True
        assert len(accepted.calls) == 1
        assert store.list_events(item.record_id) == events_before
        assert store.get(item.record_id) == reconciled
        with pytest.raises(RecoveryProtectionError, match="not found"):
            store.verify_historical_reconciliation(
                item.record_id, attestation_id="attestation:missing",
                verifier=accepted,
            )



def test_temporal_reconciliation_verifier_checks_all_three_historical_trust_domains(tmp_path):
    from aios_harness.recovery import (
        HMACSHA256RecordProtector,
        PreparedCallState,
        SQLitePreparedCallRecoveryStore,
        TemporalReconciliationAttestationVerifier,
    )

    class Registry:
        def __init__(self):
            self.calls = []

        def verify_issuer_key_and_signature(self, attestation, *, issued_at, verified_at):
            self.calls.append(("key", attestation.issuer_key_id, issued_at, verified_at))
            return attestation.signature == b"test-only-signature"

        def verify_principal_and_grant(self, attestation, *, issued_at, verified_at):
            self.calls.append((
                "grant", attestation.reconciler_principal_ref,
                attestation.authorization_grant_ref, issued_at, verified_at,
            ))
            return True

        def verify_evidence_manifest(self, attestation, *, observed_at, verified_at):
            self.calls.append((
                "evidence", attestation.evidence_refs,
                attestation.evidence_manifest_digest, observed_at, verified_at,
            ))
            return True

    path = str(tmp_path / "temporal-trust.db")
    with SQLitePreparedCallRecoveryStore(
        path,
        protector=HMACSHA256RecordProtector(b"t" * 32),
        reconciliation_verifier=_AcceptTestAttestation(),
    ) as store:
        item = _recovery_record()
        store.create(item)
        waiting = store.transition(
            item.record_id, expected_version=1,
            new_state=PreparedCallState.AWAITING_APPROVAL,
            reason_code="approval_requested", approval_ref="approval:1",
        )
        approved = store.transition(
            item.record_id, expected_version=waiting.version,
            new_state=PreparedCallState.APPROVED, reason_code="approved",
        )
        claimed = store.transition(
            item.record_id, expected_version=approved.version,
            new_state=PreparedCallState.EXECUTION_CLAIMED, reason_code="claimed",
        )
        unknown = store.transition(
            item.record_id, expected_version=claimed.version,
            new_state=PreparedCallState.UNKNOWN, reason_code="uncertain",
        )
        attestation = _matching_attestation(unknown)
        reconciled = store.reconcile_unknown(
            item.record_id, expected_version=unknown.version,
            attestation=attestation,
        )
        event = store.list_events(item.record_id)[-1]
        registry = Registry()
        verifier = TemporalReconciliationAttestationVerifier(registry)

        assert verifier.verify_historical(
            attestation, reconciled, event,
            verified_at=datetime.now(timezone.utc),
        ) is True
        assert [call[0] for call in registry.calls] == ["key", "grant", "evidence"]
        issued_at = datetime.fromisoformat(attestation.issued_at).astimezone(timezone.utc)
        assert all(call[-2] == issued_at for call in registry.calls)
        assert registry.calls[2][1] == attestation.evidence_refs
        assert registry.calls[2][2] == attestation.evidence_manifest_digest


@pytest.mark.parametrize("result", [False, 1, "true", None])
def test_temporal_reconciliation_verifier_fails_closed_for_untrusted_registry_results(tmp_path, result):
    from aios_harness.recovery import (
        HMACSHA256RecordProtector,
        PreparedCallState,
        SQLitePreparedCallRecoveryStore,
        TemporalReconciliationAttestationVerifier,
    )

    class Registry:
        def verify_issuer_key_and_signature(self, attestation, *, issued_at, verified_at):
            return result

        def verify_principal_and_grant(self, attestation, *, issued_at, verified_at):
            return True

        def verify_evidence_manifest(self, attestation, *, observed_at, verified_at):
            return True

    with SQLitePreparedCallRecoveryStore(
        str(tmp_path / "temporal-reject.db"),
        protector=HMACSHA256RecordProtector(b"u" * 32),
        reconciliation_verifier=_AcceptTestAttestation(),
    ) as store:
        item = _recovery_record()
        store.create(item)
        waiting = store.transition(
            item.record_id, expected_version=1,
            new_state=PreparedCallState.AWAITING_APPROVAL,
            reason_code="approval_requested", approval_ref="approval:1",
        )
        approved = store.transition(
            item.record_id, expected_version=waiting.version,
            new_state=PreparedCallState.APPROVED, reason_code="approved",
        )
        claimed = store.transition(
            item.record_id, expected_version=approved.version,
            new_state=PreparedCallState.EXECUTION_CLAIMED, reason_code="claimed",
        )
        unknown = store.transition(
            item.record_id, expected_version=claimed.version,
            new_state=PreparedCallState.UNKNOWN, reason_code="uncertain",
        )
        attestation = _matching_attestation(unknown)
        reconciled = store.reconcile_unknown(
            item.record_id, expected_version=unknown.version,
            attestation=attestation,
        )
        event = store.list_events(item.record_id)[-1]
        verifier = TemporalReconciliationAttestationVerifier(Registry())
        assert verifier.verify_historical(
            attestation, reconciled, event,
            verified_at=datetime.now(timezone.utc),
        ) is False


def test_temporal_reconciliation_verifier_rejects_event_outside_attestation_validity(tmp_path):
    from aios_harness.recovery import (
        HMACSHA256RecordProtector,
        PreparedCallState,
        SQLitePreparedCallRecoveryStore,
        TemporalReconciliationAttestationVerifier,
    )

    class Registry:
        def __init__(self):
            self.calls = 0

        def verify_issuer_key_and_signature(self, attestation, *, issued_at, verified_at):
            self.calls += 1
            return True

        def verify_principal_and_grant(self, attestation, *, issued_at, verified_at):
            self.calls += 1
            return True

        def verify_evidence_manifest(self, attestation, *, observed_at, verified_at):
            self.calls += 1
            return True

    with SQLitePreparedCallRecoveryStore(
        str(tmp_path / "temporal-expiry.db"),
        protector=HMACSHA256RecordProtector(b"v" * 32),
        reconciliation_verifier=_AcceptTestAttestation(),
    ) as store:
        item = _recovery_record()
        store.create(item)
        waiting = store.transition(
            item.record_id, expected_version=1,
            new_state=PreparedCallState.AWAITING_APPROVAL,
            reason_code="approval_requested", approval_ref="approval:1",
        )
        approved = store.transition(
            item.record_id, expected_version=waiting.version,
            new_state=PreparedCallState.APPROVED, reason_code="approved",
        )
        claimed = store.transition(
            item.record_id, expected_version=approved.version,
            new_state=PreparedCallState.EXECUTION_CLAIMED, reason_code="claimed",
        )
        unknown = store.transition(
            item.record_id, expected_version=claimed.version,
            new_state=PreparedCallState.UNKNOWN, reason_code="uncertain",
        )
        attestation = _matching_attestation(unknown)
        reconciled = store.reconcile_unknown(
            item.record_id, expected_version=unknown.version,
            attestation=attestation,
        )
        event = dict(store.list_events(item.record_id)[-1])
        event["created_at"] = (
            datetime.fromisoformat(attestation.expires_at) + timedelta(seconds=1)
        ).isoformat()
        registry = Registry()
        verifier = TemporalReconciliationAttestationVerifier(registry)
        assert verifier.verify_historical(
            attestation, reconciled, event,
            verified_at=datetime.now(timezone.utc),
        ) is False
        assert registry.calls == 0


def test_temporal_issuer_key_version_preserves_validity_before_later_revocation():
    from dataclasses import FrozenInstanceError
    from aios_harness.recovery import IssuerKeyVersion

    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    issued = start + timedelta(days=10)
    key = IssuerKeyVersion(
        key_id="issuer:key:1", version=1, algorithm="ed25519",
        key_material_digest="a" * 64, valid_from=start,
        valid_until=start + timedelta(days=30),
        revoked_at=start + timedelta(days=20),
        compromised_at=start + timedelta(days=25),
    )
    assert key.valid_at_issuance(issued) is True
    assert key.valid_at_issuance(start + timedelta(days=20)) is False
    assert key.valid_at_issuance(start - timedelta(microseconds=1)) is False
    with pytest.raises(FrozenInstanceError):
        key.version = 2


def test_temporal_issuer_key_version_rejects_pre_issue_compromise_and_naive_time():
    from aios_harness.recovery import IssuerKeyVersion

    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    key = IssuerKeyVersion(
        key_id="issuer:key:2", version=2, algorithm="ed25519",
        key_material_digest="b" * 64, valid_from=start,
        compromised_at=start + timedelta(days=2),
    )
    assert key.valid_at_issuance(start + timedelta(days=3)) is False
    with pytest.raises(ValueError, match="timezone-aware"):
        key.valid_at_issuance(datetime(2026, 1, 2))


def test_authorization_grant_version_uses_issue_time_not_current_status():
    from dataclasses import FrozenInstanceError
    from aios_harness.recovery import AuthorizationGrantVersion

    start = datetime(2026, 2, 1, tzinfo=timezone.utc)
    grant = AuthorizationGrantVersion(
        principal_ref="principal:1", grant_ref="grant:1", version=3,
        tenant_scope="tenant:1", policy_version="policy:7",
        allowed_actions=("crm.update", "crm.read"),
        valid_from=start, valid_until=start + timedelta(days=30),
        revoked_at=start + timedelta(days=20),
    )
    assert grant.valid_at_issuance(start + timedelta(days=10)) is True
    assert grant.valid_at_issuance(start + timedelta(days=20)) is False
    assert grant.valid_at_issuance(start - timedelta(seconds=1)) is False
    with pytest.raises(FrozenInstanceError):
        grant.policy_version = "policy:8"


def test_authorization_grant_version_rejects_invalid_actions_and_naive_timestamps():
    from aios_harness.recovery import AuthorizationGrantVersion

    start = datetime(2026, 2, 1, tzinfo=timezone.utc)
    with pytest.raises(ValueError, match="non-empty tuple"):
        AuthorizationGrantVersion(
            principal_ref="p", grant_ref="g", version=1, tenant_scope="t",
            policy_version="v1", allowed_actions=(), valid_from=start,
        )
    with pytest.raises(ValueError, match="timezone-aware"):
        AuthorizationGrantVersion(
            principal_ref="p", grant_ref="g", version=1, tenant_scope="t",
            policy_version="v1", allowed_actions=("read",),
            valid_from=datetime(2026, 2, 1),
        )


def test_evidence_manifest_version_hashes_immutable_versioned_entries():
    from dataclasses import FrozenInstanceError
    from aios_harness.recovery import EvidenceManifestVersion

    observed = datetime(2026, 3, 1, tzinfo=timezone.utc).isoformat()
    entries = (("crm:event:v4", "c" * 64, observed),)
    manifest = EvidenceManifestVersion.build("evidence:manifest:1", 1, entries)
    assert manifest.manifest_digest == hashlib.sha256(
        json.dumps(
            [("crm:event:v4", "c" * 64, datetime.fromisoformat(observed).astimezone(timezone.utc).isoformat())],
            separators=(",", ":"), ensure_ascii=False,
        ).encode("utf-8")
    ).hexdigest()
    with pytest.raises(FrozenInstanceError):
        manifest.version = 2
    with pytest.raises(ValueError, match="does not match"):
        replace(manifest, entries=(("crm:event:v4", "d" * 64, observed),))
    with pytest.raises(ValueError, match="duplicates"):
        EvidenceManifestVersion.build(
            "evidence:manifest:2", 1,
            (("same", "a" * 64, observed), ("same", "b" * 64, observed)),
        )


def test_temporal_key_and_grant_validity_intervals_are_start_inclusive_end_exclusive():
    from aios_harness.recovery import IssuerKeyVersion, AuthorizationGrantVersion

    start = datetime(2026, 4, 1, tzinfo=timezone.utc)
    end = start + timedelta(days=5)
    key = IssuerKeyVersion(
        key_id="issuer:key:boundary", version=1, algorithm="ed25519",
        key_material_digest="e" * 64, valid_from=start, valid_until=end,
    )
    grant = AuthorizationGrantVersion(
        principal_ref="principal:boundary", grant_ref="grant:boundary",
        version=1, tenant_scope="tenant:boundary", policy_version="policy:1",
        allowed_actions=("read",), valid_from=start, valid_until=end,
    )
    assert key.valid_at_issuance(start) is True
    assert grant.valid_at_issuance(start) is True
    assert key.valid_at_issuance(end - timedelta(microseconds=1)) is True
    assert grant.valid_at_issuance(end - timedelta(microseconds=1)) is True
    assert key.valid_at_issuance(end) is False
    assert grant.valid_at_issuance(end) is False


def test_temporal_issuer_key_resolver_requires_one_version_valid_at_issuance():
    from aios_harness.recovery import IssuerKeyVersion, TemporalIssuerKeyResolver, RecoveryProtectionError

    start = datetime(2026, 5, 1, tzinfo=timezone.utc)
    first = IssuerKeyVersion(
        key_id="issuer:rotating", version=1, algorithm="ed25519",
        key_material_digest="1" * 64, valid_from=start,
        valid_until=start + timedelta(days=10),
    )
    second = IssuerKeyVersion(
        key_id="issuer:rotating", version=2, algorithm="ed25519",
        key_material_digest="2" * 64, valid_from=start + timedelta(days=10),
    )
    resolver = TemporalIssuerKeyResolver((first, second))
    assert resolver.resolve(
        "issuer:rotating", issued_at=start + timedelta(days=2)
    ) is first
    assert resolver.resolve(
        "issuer:rotating", issued_at=start + timedelta(days=10)
    ) is second
    overlapping = replace(second, valid_from=start + timedelta(days=5))
    ambiguous = TemporalIssuerKeyResolver((first, overlapping))
    with pytest.raises(RecoveryProtectionError, match="ambiguous"):
        ambiguous.resolve(
            "issuer:rotating", issued_at=start + timedelta(days=7)
        )


def test_temporal_authorization_resolver_binds_principal_tenant_action_and_time():
    from aios_harness.recovery import (
        AuthorizationGrantVersion, TemporalAuthorizationResolver,
        RecoveryProtectionError,
    )

    start = datetime(2026, 6, 1, tzinfo=timezone.utc)
    grant = AuthorizationGrantVersion(
        principal_ref="principal:crm", grant_ref="grant:crm",
        version=4, tenant_scope="tenant:acme", policy_version="policy:9",
        allowed_actions=("crm.read", "crm.update"), valid_from=start,
        revoked_at=start + timedelta(days=5),
    )
    resolver = TemporalAuthorizationResolver((grant,))
    assert resolver.resolve(
        "principal:crm", "grant:crm", "tenant:acme", "crm.update",
        issued_at=start + timedelta(days=2),
    ) is grant
    for args, at in (
        (("principal:other", "grant:crm", "tenant:acme", "crm.update"), start),
        (("principal:crm", "grant:crm", "tenant:other", "crm.update"), start),
        (("principal:crm", "grant:crm", "tenant:acme", "crm.delete"), start),
        (("principal:crm", "grant:crm", "tenant:acme", "crm.update"), start + timedelta(days=5)),
    ):
        with pytest.raises(RecoveryProtectionError):
            resolver.resolve(*args, issued_at=at)


def test_temporal_evidence_resolver_checks_manifest_digest_refs_and_observation_time():
    from aios_harness.recovery import (
        EvidenceManifestVersion, TemporalEvidenceResolver, RecoveryProtectionError,
    )

    observed = datetime(2026, 7, 1, tzinfo=timezone.utc)
    entry_time = observed.isoformat()
    manifest = EvidenceManifestVersion.build(
        "evidence:manifest:7", 7,
        (("crm:event:7", "7" * 64, entry_time),),
    )
    resolver = TemporalEvidenceResolver((manifest,))
    assert resolver.resolve(
        manifest.manifest_digest, ("crm:event:7",),
        observed_at=observed + timedelta(seconds=1),
    ) is manifest
    for digest, refs, at in (
        ("8" * 64, ("crm:event:7",), observed + timedelta(seconds=1)),
        (manifest.manifest_digest, ("crm:event:other",), observed + timedelta(seconds=1)),
        (manifest.manifest_digest, ("crm:event:7",), observed - timedelta(seconds=1)),
    ):
        with pytest.raises(RecoveryProtectionError):
            resolver.resolve(digest, refs, observed_at=at)

    for invalid_refs in (
        ("crm:event:7", "crm:event:7"),
        ("crm:event:7", ""),
        ("crm:event:7", 7),
        ("crm:event:7", None),
    ):
        with pytest.raises(RecoveryProtectionError, match="evidence references"):
            resolver.resolve(
                manifest.manifest_digest, invalid_refs,
                observed_at=observed + timedelta(seconds=1),
            )


def test_temporal_resolvers_reject_mutable_catalog_inputs():
    from aios_harness.recovery import (
        TemporalIssuerKeyResolver, TemporalAuthorizationResolver,
        TemporalEvidenceResolver, RecoveryProtectionError,
    )

    for resolver in (
        TemporalIssuerKeyResolver, TemporalAuthorizationResolver,
        TemporalEvidenceResolver,
    ):
        with pytest.raises(RecoveryProtectionError, match="immutable tuple"):
            resolver([])


def test_resolved_temporal_trust_adapter_binds_all_three_host_verification_callbacks():
    from aios_harness.recovery import (
        AuthorizationGrantVersion, EvidenceManifestVersion, IssuerKeyVersion,
        TemporalAuthorizationResolver, TemporalEvidenceResolver,
        TemporalIssuerKeyResolver, ResolvedTemporalReconciliationTrustAdapter,
    )

    issued_at = datetime.now(timezone.utc)
    observed_at = issued_at
    evidence_ref = "crm-event:version:4"
    manifest = EvidenceManifestVersion.build(
        "manifest:attestation:1", 1,
        ((evidence_ref, "d" * 64, observed_at.isoformat()),),
    )
    attestation = _attestation(
        issued_at=issued_at.isoformat(),
        expires_at=(issued_at + timedelta(minutes=5)).isoformat(),
        evidence_refs=(evidence_ref,),
        evidence_manifest_digest=manifest.manifest_digest,
    )
    key = IssuerKeyVersion(
        key_id=attestation.issuer_key_id, version=2, algorithm="ed25519",
        key_material_digest="a" * 64,
        valid_from=issued_at - timedelta(days=1),
    )
    grant = AuthorizationGrantVersion(
        principal_ref=attestation.reconciler_principal_ref,
        grant_ref=attestation.authorization_grant_ref, version=3,
        tenant_scope=attestation.tenant_scope, policy_version="policy:3",
        allowed_actions=(attestation.action,),
        valid_from=issued_at - timedelta(days=1),
    )
    calls = []
    adapter = ResolvedTemporalReconciliationTrustAdapter(
        issuer_keys=TemporalIssuerKeyResolver((key,)),
        authorization=TemporalAuthorizationResolver((grant,)),
        evidence=TemporalEvidenceResolver((manifest,)),
        verify_signature=lambda received, version: (
            calls.append(("signature", received, version)) or True
        ),
        verify_authorization_policy=lambda received, version: (
            calls.append(("authorization", received, version)) or True
        ),
        verify_evidence_content=lambda received, version, verified_at: (
            calls.append(("evidence", received, version, verified_at)) or True
        ),
    )
    verified_at = issued_at + timedelta(minutes=1)
    assert adapter.verify_issuer_key_and_signature(
        attestation, issued_at=issued_at, verified_at=verified_at,
    ) is True
    assert adapter.verify_principal_and_grant(
        attestation, issued_at=issued_at, verified_at=verified_at,
    ) is True
    assert adapter.verify_evidence_manifest(
        attestation, observed_at=observed_at, verified_at=verified_at,
    ) is True
    assert [call[0] for call in calls] == [
        "signature", "authorization", "evidence",
    ]


def test_resolved_temporal_trust_adapter_fails_closed_for_non_literal_true_callbacks():
    from aios_harness.recovery import (
        AuthorizationGrantVersion, EvidenceManifestVersion, IssuerKeyVersion,
        TemporalAuthorizationResolver, TemporalEvidenceResolver,
        TemporalIssuerKeyResolver, ResolvedTemporalReconciliationTrustAdapter,
    )

    issued_at = datetime.now(timezone.utc)
    evidence_ref = "crm-event:version:4"
    manifest = EvidenceManifestVersion.build(
        "manifest:nonliteral", 1,
        ((evidence_ref, "e" * 64, issued_at.isoformat()),),
    )
    attestation = _attestation(
        issued_at=issued_at.isoformat(),
        expires_at=(issued_at + timedelta(minutes=5)).isoformat(),
        evidence_refs=(evidence_ref,),
        evidence_manifest_digest=manifest.manifest_digest,
    )
    key = IssuerKeyVersion(
        key_id=attestation.issuer_key_id, version=1, algorithm="ed25519",
        key_material_digest="a" * 64, valid_from=issued_at - timedelta(days=1),
    )
    grant = AuthorizationGrantVersion(
        principal_ref=attestation.reconciler_principal_ref,
        grant_ref=attestation.authorization_grant_ref, version=1,
        tenant_scope=attestation.tenant_scope, policy_version="p1",
        allowed_actions=(attestation.action,),
        valid_from=issued_at - timedelta(days=1),
    )
    for result in (False, 1, "true", None):
        adapter = ResolvedTemporalReconciliationTrustAdapter(
            issuer_keys=TemporalIssuerKeyResolver((key,)),
            authorization=TemporalAuthorizationResolver((grant,)),
            evidence=TemporalEvidenceResolver((manifest,)),
            verify_signature=lambda *_args, value=result: value,
            verify_authorization_policy=lambda *_args, value=result: value,
            verify_evidence_content=lambda *_args, value=result: value,
        )
        assert adapter.verify_issuer_key_and_signature(
            attestation, issued_at=issued_at, verified_at=issued_at,
        ) is False
        assert adapter.verify_principal_and_grant(
            attestation, issued_at=issued_at, verified_at=issued_at,
        ) is False
        assert adapter.verify_evidence_manifest(
            attestation, observed_at=issued_at, verified_at=issued_at,
        ) is False


def test_resolved_temporal_trust_adapter_rejects_missing_historical_versions():
    from aios_harness.recovery import (
        TemporalAuthorizationResolver, TemporalEvidenceResolver,
        TemporalIssuerKeyResolver, ResolvedTemporalReconciliationTrustAdapter,
        RecoveryProtectionError,
    )

    attestation = _attestation()
    issued_at = datetime.fromisoformat(attestation.issued_at).astimezone(timezone.utc)
    adapter = ResolvedTemporalReconciliationTrustAdapter(
        issuer_keys=TemporalIssuerKeyResolver(()),
        authorization=TemporalAuthorizationResolver(()),
        evidence=TemporalEvidenceResolver(()),
        verify_signature=lambda *_args: True,
        verify_authorization_policy=lambda *_args: True,
        verify_evidence_content=lambda *_args: True,
    )
    with pytest.raises(RecoveryProtectionError, match="issuer key version"):
        adapter.verify_issuer_key_and_signature(
            attestation, issued_at=issued_at, verified_at=issued_at,
        )



def _trust_record_fixtures():
    from aios_harness.recovery import (
        AuthorizationGrantStatus,
        AuthorizationGrantStatusEvent,
        AuthorizationGrantVersionRecord,
        EvidenceManifestVersionRecord,
        EvidenceObjectVersionEntry,
        IssuerKeyStatus,
        IssuerKeyStatusEvent,
        IssuerKeyVersionRecord,
    )

    instant = datetime(2026, 12, 31, 12, 0, tzinfo=timezone.utc)
    provenance = "f" * 64
    evidence_entries = (
        EvidenceObjectVersionEntry(
            immutable_object_version_ref="s3://evidence/object-a?versionId=17",
            content_sha256="a" * 64,
            observed_at=instant,
        ),
        EvidenceObjectVersionEntry(
            immutable_object_version_ref="s3://evidence/object-b?versionId=29",
            content_sha256="b" * 64,
            observed_at=instant - timedelta(minutes=1),
        ),
    )
    return (
        IssuerKeyVersionRecord(
            issuer_ref="issuer:1", key_id="key:1", version=2,
            algorithm="Ed25519", protected_key_ref="kms://key/1/version/2",
            key_material_digest="c" * 64, valid_from=instant,
            valid_until=instant + timedelta(days=30),
            source_record_ref="kms-audit:record:2", source_cursor="kms-seq:42",
            source_provenance_digest=provenance,
        ),
        IssuerKeyStatusEvent(
            event_id="key-status:1", issuer_ref="issuer:1", key_id="key:1",
            key_version=2, status=IssuerKeyStatus.REVOKED,
            effective_at=instant - timedelta(hours=1),
            source_record_ref="kms-audit:revoke:1", source_cursor="kms-seq:43",
            source_provenance_digest=provenance,
        ),
        AuthorizationGrantVersionRecord(
            principal_ref="principal:1", grant_ref="grant:1", version=3,
            tenant_scope="tenant:1", policy_version="policy:8",
            allowed_actions=("customer.read", "customer.update"),
            valid_from=instant, valid_until=instant + timedelta(days=1),
            authority_ref="iam:authority:1", source_record_ref="iam:grant:3",
            source_cursor="iam-seq:81", source_provenance_digest=provenance,
        ),
        AuthorizationGrantStatusEvent(
            event_id="grant-status:1", principal_ref="principal:1",
            grant_ref="grant:1", grant_version=3,
            status=AuthorizationGrantStatus.SUSPENDED,
            effective_at=instant - timedelta(minutes=10),
            source_record_ref="iam:suspend:1", source_cursor="iam-seq:82",
            source_provenance_digest=provenance,
        ),
        EvidenceManifestVersionRecord.build(
            manifest_ref="evidence-manifest:1", version=4, entries=evidence_entries,
            authority_ref="evidence:authority:1", source_record_ref="evidence:manifest:4",
            source_cursor="evidence-seq:19", source_provenance_digest=provenance,
        ),
    )


def test_temporal_trust_append_records_have_domain_separated_canonical_digests():
    records = _trust_record_fixtures()
    expected_types = (
        "issuer_key_version",
        "issuer_key_status_event",
        "authorization_grant_version",
        "authorization_grant_status_event",
        "evidence_manifest_version",
    )
    for record, expected_type in zip(records, expected_types, strict=True):
        payload = json.loads(record.canonical_payload())
        assert payload["protocol_version"] == 1
        assert payload["record_type"] == expected_type
        assert len(record.record_digest) == 64
        assert record.record_digest == hashlib.sha256(record.canonical_payload()).hexdigest()


def test_temporal_trust_record_canonical_timestamps_normalize_to_utc():
    from aios_harness.recovery import IssuerKeyVersionRecord

    utc = datetime(2026, 12, 31, 12, 0, tzinfo=timezone.utc)
    offset = timezone(timedelta(hours=8))
    local = utc.astimezone(offset)
    common = {
        "issuer_ref": "issuer:1", "key_id": "key:1", "version": 1,
        "algorithm": "Ed25519", "protected_key_ref": "kms://key/1",
        "key_material_digest": "a" * 64, "valid_until": None,
        "source_record_ref": "source:1", "source_cursor": "cursor:1",
        "source_provenance_digest": "b" * 64,
    }
    first = IssuerKeyVersionRecord(valid_from=utc, **common)
    second = IssuerKeyVersionRecord(valid_from=local, **common)
    assert first.canonical_payload() == second.canonical_payload()
    assert json.loads(first.canonical_payload())["record"]["valid_from"].endswith("+00:00")


def test_evidence_manifest_digest_binds_order_and_immutable_object_versions():
    from dataclasses import replace
    from aios_harness.recovery import EvidenceManifestVersionRecord

    manifest = _trust_record_fixtures()[-1]
    reversed_entries = tuple(reversed(manifest.entries))
    assert EvidenceManifestVersionRecord.entries_digest(reversed_entries) != manifest.manifest_digest
    with pytest.raises(ValueError, match="canonical ordered entries"):
        replace(manifest, entries=reversed_entries)


def test_temporal_trust_records_are_frozen_and_do_not_accept_caller_recorded_sequence():
    from dataclasses import FrozenInstanceError

    record = _trust_record_fixtures()[0]
    with pytest.raises(FrozenInstanceError):
        record.version = 9
    assert "recorded_sequence" not in json.loads(record.canonical_payload())["record"]


@pytest.mark.parametrize(
    "factory",
    [
        lambda: _trust_record_fixtures()[0].__class__(
            issuer_ref="issuer:1", key_id="key:1", version=True,
            algorithm="Ed25519", protected_key_ref="kms://key/1",
            key_material_digest="a" * 64, valid_from=datetime.now(),
            valid_until=None, source_record_ref="source:1", source_cursor="cursor:1",
            source_provenance_digest="b" * 64,
        ),
        lambda: _trust_record_fixtures()[1].__class__(
            event_id="event:1", issuer_ref="issuer:1", key_id="key:1",
            key_version=1, status="revoked", effective_at=datetime.now(timezone.utc),
            source_record_ref="source:1", source_cursor="cursor:1",
            source_provenance_digest="b" * 64,
        ),
    ],
)
def test_temporal_trust_records_reject_invalid_version_and_status_shapes(factory):
    with pytest.raises(ValueError):
        factory()


def test_evidence_manifest_rejects_duplicate_immutable_object_version_refs():
    from aios_harness.recovery import EvidenceManifestVersionRecord

    manifest = _trust_record_fixtures()[-1]
    duplicate = (manifest.entries[0], manifest.entries[0])
    with pytest.raises(ValueError, match="unique"):
        EvidenceManifestVersionRecord.build(
            manifest_ref="manifest:duplicate", version=1, entries=duplicate,
            authority_ref="evidence:authority:1", source_record_ref="source:1",
            source_cursor="cursor:1", source_provenance_digest="f" * 64,
        )



def _trust_checkpoint_fixture():
    from aios_harness.recovery import TrustHistoryCheckpointRef

    return TrustHistoryCheckpointRef(
        sequence=7,
        checkpoint_id="trust-checkpoint:7",
        checkpoint_digest="c" * 64,
        signer_key_ref="kms://trust-checkpoint-signer/version/3",
        signature=b"test-only-checkpoint-signature",
    )


def test_trust_history_checkpoint_ref_is_immutable_and_requires_signed_digest():
    from dataclasses import FrozenInstanceError
    from aios_harness.recovery import TrustHistoryCheckpointRef

    checkpoint = _trust_checkpoint_fixture()
    with pytest.raises(FrozenInstanceError):
        checkpoint.sequence = 8
    with pytest.raises(ValueError, match="signature"):
        TrustHistoryCheckpointRef(
            sequence=1, checkpoint_id="checkpoint:1",
            checkpoint_digest="a" * 64, signer_key_ref="kms://signer/1",
            signature=bytearray(b"mutable"),
        )
    with pytest.raises(ValueError, match="sequence"):
        TrustHistoryCheckpointRef(
            sequence=True, checkpoint_id="checkpoint:1",
            checkpoint_digest="a" * 64, signer_key_ref="kms://signer/1",
            signature=b"signature",
        )


def test_trust_history_append_batch_requires_typed_immutable_items_and_cursors():
    from aios_harness.recovery import TrustHistoryAppendBatch

    record = _trust_record_fixtures()[0]
    batch = TrustHistoryAppendBatch(
        batch_id="trust-batch:1",
        items=(record,),
        source_cursor_refs=("kms-seq:42",),
    )
    assert batch.items == (record,)
    with pytest.raises(ValueError, match="immutable tuple"):
        TrustHistoryAppendBatch(
            batch_id="trust-batch:2", items=[record],
            source_cursor_refs=("kms-seq:42",),
        )
    with pytest.raises(ValueError, match="duplicates"):
        TrustHistoryAppendBatch(
            batch_id="trust-batch:3", items=(record,),
            source_cursor_refs=("kms-seq:42", "kms-seq:42"),
        )
    with pytest.raises(ValueError, match="unsupported"):
        TrustHistoryAppendBatch(
            batch_id="trust-batch:4", items=(object(),),
            source_cursor_refs=("kms-seq:42",),
        )


def test_temporal_trust_snapshot_binds_checkpoint_and_rejects_future_status_or_evidence():
    from dataclasses import replace
    from aios_harness.recovery import (
        EvidenceManifestVersionRecord,
        EvidenceObjectVersionEntry,
        TemporalTrustSnapshot,
    )

    records = _trust_record_fixtures()
    valid_at = datetime(2026, 12, 31, 12, 0, tzinfo=timezone.utc)
    snapshot = TemporalTrustSnapshot(
        checkpoint=_trust_checkpoint_fixture(),
        valid_at=valid_at,
        issuer_key_versions=(records[0],),
        issuer_key_status_events=(),
        authorization_grant_versions=(records[2],),
        authorization_grant_status_events=(),
        evidence_manifest_versions=(records[4],),
    )
    assert snapshot.checkpoint.sequence == 7
    assert snapshot.issuer_key_versions == (records[0],)

    future_key_event = replace(records[1], effective_at=valid_at + timedelta(seconds=1))
    with pytest.raises(ValueError, match="after valid_at"):
        TemporalTrustSnapshot(
            checkpoint=_trust_checkpoint_fixture(),
            valid_at=valid_at,
            issuer_key_versions=(),
            issuer_key_status_events=(future_key_event,),
            authorization_grant_versions=(),
            authorization_grant_status_events=(),
            evidence_manifest_versions=(),
        )

    future_entry = EvidenceObjectVersionEntry(
        immutable_object_version_ref="s3://evidence/future?versionId=1",
        content_sha256="d" * 64,
        observed_at=valid_at + timedelta(seconds=1),
    )
    future_manifest = EvidenceManifestVersionRecord.build(
        manifest_ref="evidence-manifest:future",
        version=1,
        entries=(future_entry,),
        authority_ref="evidence:authority:1",
        source_record_ref="evidence:future:1",
        source_cursor="evidence-seq:20",
        source_provenance_digest="f" * 64,
    )
    with pytest.raises(ValueError, match="after valid_at"):
        TemporalTrustSnapshot(
            checkpoint=_trust_checkpoint_fixture(),
            valid_at=valid_at,
            issuer_key_versions=(),
            issuer_key_status_events=(),
            authorization_grant_versions=(),
            authorization_grant_status_events=(),
            evidence_manifest_versions=(future_manifest,),
        )

    with pytest.raises(ValueError, match="immutable tuple"):
        TemporalTrustSnapshot(
            checkpoint=_trust_checkpoint_fixture(),
            valid_at=valid_at,
            issuer_key_versions=[records[0]],
            issuer_key_status_events=(),
            authorization_grant_versions=(),
            authorization_grant_status_events=(),
            evidence_manifest_versions=(),
        )

def test_temporal_trust_history_store_is_a_protocol_contract():
    from typing import Protocol
    from aios_harness.recovery import TemporalTrustHistoryStore

    assert issubclass(TemporalTrustHistoryStore, Protocol)
    assert {
        "current_checkpoint", "append_batch", "read_snapshot", "verify_snapshot",
    }.issubset(TemporalTrustHistoryStore.__dict__)


def test_trust_history_append_batch_requires_each_items_exact_source_cursor():
    from aios_harness.recovery import TrustHistoryAppendBatch

    record = _trust_record_fixtures()[0]
    with pytest.raises(ValueError, match="cover every"):
        TrustHistoryAppendBatch(
            batch_id="trust-batch:missing-cursor",
            items=(record,),
            source_cursor_refs=("different-source:cursor:1",),
        )


def test_trust_history_append_batch_rejects_duplicate_record_identity():
    from aios_harness.recovery import TrustHistoryAppendBatch

    record = _trust_record_fixtures()[0]
    with pytest.raises(ValueError, match="duplicate immutable record identity"):
        TrustHistoryAppendBatch(
            batch_id="trust-batch:duplicate-record",
            items=(record, record),
            source_cursor_refs=("kms-seq:42",),
        )
