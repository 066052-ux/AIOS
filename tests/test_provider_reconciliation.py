from __future__ import annotations

import pytest
from datetime import datetime, timedelta, timezone

from aios_harness.contracts import SideEffectClass
from aios_harness.gateway import (
    PermissionUnavailable, PermissionDecisionInvalid, ToolGateway, ToolRegistry,
    ToolSpec, _tool_spec_digest,
)
from aios_harness.provider_reconciliation import (
    ProviderEvidenceTrust, ProviderVerifierTrustPolicy,
    ProviderLookupResult, ProviderOperationOutcome, SQLiteEvidenceReplayStore,
)


class AllowAll:
    def evaluate(self, request):
        raise AssertionError("provider lookup must not evaluate or execute a tool request")


class LookupAdapter:
    def __init__(self, result=None):
        self.result = result or ProviderLookupResult(ProviderOperationOutcome.PENDING)
        self.lookup_calls = []
        self.invoke_calls = []

    def lookup_operation(self, provider_operation_ref):
        self.lookup_calls.append(provider_operation_ref)
        return self.result

    def invoke(self, call, *, timeout_seconds):
        self.invoke_calls.append(call)
        raise AssertionError("provider lookup must never invoke the adapter")


def _gateway(adapter, *, evidence_verifier=None, evidence_replay_store=None, verifier_trust_policy=None):
    registry = ToolRegistry()
    spec = ToolSpec(
        "billing", "v2", "charge",
        {"type": "object", "properties": {"amount": {"type": "number"}},
         "required": ["amount"], "additionalProperties": False},
        side_effect_class=SideEffectClass.CONSEQUENTIAL,
    )
    registry.register(spec, adapter)
    return ToolGateway(
        registry, AllowAll(), evidence_verifier=evidence_verifier,
        evidence_replay_store=evidence_replay_store,
        expected_verifier_identity="verifier:test" if evidence_verifier is not None and verifier_trust_policy is None else None,
        verifier_trust_policy=verifier_trust_policy,
    ), spec


def test_provider_lookup_is_typed_read_only_and_bound_to_exact_tool_spec():
    adapter = LookupAdapter()
    gateway, spec = _gateway(adapter)

    result = gateway.lookup_provider_operation(
        tool_name="billing", tool_version="v2", action="charge",
        tool_spec_digest=_tool_spec_digest(spec),
        provider_operation_ref="provider-op:opaque-123",
    )

    assert result.outcome is ProviderOperationOutcome.PENDING
    assert adapter.lookup_calls == ["provider-op:opaque-123"]
    assert adapter.invoke_calls == []


def test_provider_lookup_rejects_tool_spec_fingerprint_mismatch():
    adapter = LookupAdapter()
    gateway, _ = _gateway(adapter)

    with pytest.raises(PermissionDecisionInvalid):
        gateway.lookup_provider_operation(
            tool_name="billing", tool_version="v2", action="charge",
            tool_spec_digest="0" * 64, provider_operation_ref="provider-op:1",
        )

    assert adapter.lookup_calls == []
    assert adapter.invoke_calls == []


def test_provider_lookup_fails_closed_when_adapter_has_no_lookup_capability():
    class InvokeOnly:
        def invoke(self, call, *, timeout_seconds):
            raise AssertionError("must not invoke")

    gateway, spec = _gateway(InvokeOnly())

    with pytest.raises(PermissionUnavailable):
        gateway.lookup_provider_operation(
            tool_name="billing", tool_version="v2", action="charge",
            tool_spec_digest=_tool_spec_digest(spec), provider_operation_ref="provider-op:1",
        )


def test_provider_lookup_rejects_untyped_adapter_response():
    adapter = LookupAdapter(result="SUCCEEDED")
    gateway, spec = _gateway(adapter)

    with pytest.raises(PermissionDecisionInvalid):
        gateway.lookup_provider_operation(
            tool_name="billing", tool_version="v2", action="charge",
            tool_spec_digest=_tool_spec_digest(spec), provider_operation_ref="provider-op:1",
        )

    assert adapter.invoke_calls == []


def test_gateway_stamps_unverified_evidence_provenance_and_digest():
    from aios_harness.provider_reconciliation import ProviderEvidenceTrust

    adapter = LookupAdapter(ProviderLookupResult(
        ProviderOperationOutcome.SUCCEEDED,
        provider_status_code="200",
        evidence_ref="provider://opaque/operation-7",
        evidence_trust=ProviderEvidenceTrust.PROVIDER_SIGNED,
    ))
    gateway, spec = _gateway(adapter)

    result = gateway.lookup_provider_operation(
        tool_name="billing", tool_version="v2", action="charge",
        tool_spec_digest=_tool_spec_digest(spec),
        provider_operation_ref="provider-op:opaque-123",
    )

    assert result.evidence_trust is ProviderEvidenceTrust.UNVERIFIED
    assert result.adapter_identity.endswith(".LookupAdapter")
    assert result.observed_at is not None and result.observed_at.tzinfo is not None
    assert len(result.evidence_digest) == 64
    assert result.evidence_ref == "provider://opaque/operation-7"


def test_provider_lookup_never_treats_opaque_evidence_ref_as_business_verification():
    from aios_harness.provider_reconciliation import ProviderEvidenceTrust

    adapter = LookupAdapter(ProviderLookupResult(
        ProviderOperationOutcome.SUCCEEDED, evidence_ref="https://provider.invalid/receipt/123",
    ))
    gateway, spec = _gateway(adapter)
    result = gateway.lookup_provider_operation(
        tool_name="billing", tool_version="v2", action="charge",
        tool_spec_digest=_tool_spec_digest(spec), provider_operation_ref="provider-op:1",
    )

    assert result.outcome is ProviderOperationOutcome.SUCCEEDED
    assert result.evidence_trust is ProviderEvidenceTrust.UNVERIFIED
    assert result.evidence_ref is not None
    assert result.evidence_digest is not None


def test_only_independent_verifier_can_upgrade_provider_evidence_trust():
    from aios_harness.provider_reconciliation import ProviderEvidenceTrust

    class IndependentVerifier:
        def __init__(self):
            self.observations = []

        def verify(self, observation):
            self.observations.append(observation)
            assert observation.evidence_trust is ProviderEvidenceTrust.UNVERIFIED
            assert observation.adapter_identity.endswith(".LookupAdapter")
            from aios_harness.provider_reconciliation import EvidenceVerificationResult
            return EvidenceVerificationResult(
                trust=ProviderEvidenceTrust.EXTERNALLY_VERIFIED,
                verifier_identity="verifier:test", verified_at=datetime.now(timezone.utc),
                evidence_digest=observation.evidence_digest,
                provider_operation_ref="provider-op:1",
                adapter_identity=observation.adapter_identity,
                observed_at=observation.observed_at,
            )

    verifier = IndependentVerifier()
    adapter = LookupAdapter(ProviderLookupResult(
        ProviderOperationOutcome.SUCCEEDED,
        evidence_trust=ProviderEvidenceTrust.PROVIDER_SIGNED,
    ))
    gateway, spec = _gateway(adapter, evidence_verifier=verifier)
    result = gateway.lookup_provider_operation(
        tool_name="billing", tool_version="v2", action="charge",
        tool_spec_digest=_tool_spec_digest(spec), provider_operation_ref="provider-op:1",
    )
    assert result.evidence_trust is ProviderEvidenceTrust.EXTERNALLY_VERIFIED
    assert len(verifier.observations) == 1
    assert adapter.invoke_calls == []


def test_invalid_independent_verifier_result_fails_closed():
    class InvalidVerifier:
        def verify(self, observation):
            return "EXTERNALLY_VERIFIED"

    adapter = LookupAdapter(ProviderLookupResult(ProviderOperationOutcome.SUCCEEDED))
    gateway, spec = _gateway(adapter, evidence_verifier=InvalidVerifier())
    with pytest.raises(PermissionDecisionInvalid):
        gateway.lookup_provider_operation(
            tool_name="billing", tool_version="v2", action="charge",
            tool_spec_digest=_tool_spec_digest(spec), provider_operation_ref="provider-op:1",
        )
    assert adapter.invoke_calls == []


def test_stale_verifier_timestamp_is_rejected():
    from aios_harness.provider_reconciliation import EvidenceVerificationResult, ProviderEvidenceTrust

    class StaleVerifier:
        def verify(self, observation):
            return EvidenceVerificationResult(
                trust=ProviderEvidenceTrust.EXTERNALLY_VERIFIED,
                verifier_identity="verifier:test",
                verified_at=datetime.now(timezone.utc) - timedelta(minutes=10),
                evidence_digest=observation.evidence_digest,
                provider_operation_ref="provider-op:stale",
                adapter_identity=observation.adapter_identity,
                observed_at=observation.observed_at,
            )

    gateway, spec = _gateway(LookupAdapter(ProviderLookupResult(ProviderOperationOutcome.SUCCEEDED)), evidence_verifier=StaleVerifier())
    with pytest.raises(PermissionDecisionInvalid, match="freshness"):
        gateway.lookup_provider_operation(tool_name="billing", tool_version="v2", action="charge", tool_spec_digest=_tool_spec_digest(spec), provider_operation_ref="provider-op:stale")


def test_verifier_identity_mismatch_is_rejected():
    from aios_harness.provider_reconciliation import EvidenceVerificationResult, ProviderEvidenceTrust

    class WrongIdentityVerifier:
        def verify(self, observation):
            return EvidenceVerificationResult(ProviderEvidenceTrust.EXTERNALLY_VERIFIED, "verifier:other", datetime.now(timezone.utc), observation.evidence_digest, "provider-op:identity", observation.adapter_identity, observation.observed_at)

    gateway, spec = _gateway(LookupAdapter(ProviderLookupResult(ProviderOperationOutcome.SUCCEEDED)), evidence_verifier=WrongIdentityVerifier())
    with pytest.raises(PermissionDecisionInvalid, match="identity"):
        gateway.lookup_provider_operation(tool_name="billing", tool_version="v2", action="charge", tool_spec_digest=_tool_spec_digest(spec), provider_operation_ref="provider-op:identity")


def test_duplicate_verified_evidence_digest_is_rejected():
    from aios_harness.provider_reconciliation import EvidenceVerificationResult, ProviderEvidenceTrust

    class Verifier:
        def verify(self, observation):
            return EvidenceVerificationResult(ProviderEvidenceTrust.EXTERNALLY_VERIFIED, "verifier:test", datetime.now(timezone.utc), observation.evidence_digest, "provider-op:duplicate", observation.adapter_identity, observation.observed_at)

    adapter = LookupAdapter(ProviderLookupResult(ProviderOperationOutcome.SUCCEEDED, evidence_ref="same-evidence"))
    gateway, spec = _gateway(adapter, evidence_verifier=Verifier())
    kwargs = dict(tool_name="billing", tool_version="v2", action="charge", tool_spec_digest=_tool_spec_digest(spec), provider_operation_ref="provider-op:duplicate")
    gateway.lookup_provider_operation(**kwargs)
    with pytest.raises(PermissionDecisionInvalid, match="duplicate"):
        gateway.lookup_provider_operation(**kwargs)


def test_verifier_exception_fails_closed():
    class BrokenVerifier:
        def verify(self, observation):
            raise RuntimeError("verification unavailable")

    gateway, spec = _gateway(LookupAdapter(ProviderLookupResult(ProviderOperationOutcome.SUCCEEDED)), evidence_verifier=BrokenVerifier())
    with pytest.raises(PermissionDecisionInvalid, match="verification failed"):
        gateway.lookup_provider_operation(tool_name="billing", tool_version="v2", action="charge", tool_spec_digest=_tool_spec_digest(spec), provider_operation_ref="provider-op:error")



def test_verifier_attestation_cannot_be_reused_for_another_provider_operation():
    from aios_harness.provider_reconciliation import EvidenceVerificationResult, ProviderEvidenceTrust

    class ReboundVerifier:
        def verify(self, observation):
            return EvidenceVerificationResult(
                trust=ProviderEvidenceTrust.EXTERNALLY_VERIFIED,
                verifier_identity="verifier:test",
                verified_at=datetime.now(timezone.utc),
                evidence_digest=observation.evidence_digest,
                provider_operation_ref="provider-op:some-other-operation",
                adapter_identity=observation.adapter_identity,
                observed_at=observation.observed_at,
            )

    gateway, spec = _gateway(
        LookupAdapter(ProviderLookupResult(ProviderOperationOutcome.SUCCEEDED)),
        evidence_verifier=ReboundVerifier(),
    )
    with pytest.raises(PermissionDecisionInvalid, match="binding"):
        gateway.lookup_provider_operation(
            tool_name="billing", tool_version="v2", action="charge",
            tool_spec_digest=_tool_spec_digest(spec),
            provider_operation_ref="provider-op:target",
        )

def test_stale_provider_observation_is_rejected_even_when_verifier_is_fresh():
    from aios_harness.provider_reconciliation import EvidenceVerificationResult, ProviderEvidenceTrust

    class FreshVerifier:
        def verify(self, observation):
            return EvidenceVerificationResult(
                trust=ProviderEvidenceTrust.EXTERNALLY_VERIFIED,
                verifier_identity="verifier:test",
                verified_at=datetime.now(timezone.utc),
                evidence_digest=observation.evidence_digest,
                provider_operation_ref="provider-op:old-observation",
                adapter_identity=observation.adapter_identity,
                observed_at=observation.observed_at,
            )

    class OldObservationAdapter(LookupAdapter):
        def lookup_operation(self, provider_operation_ref):
            self.lookup_calls.append(provider_operation_ref)
            return ProviderLookupResult(
                ProviderOperationOutcome.SUCCEEDED,
                observed_at=datetime.now(timezone.utc) - timedelta(minutes=10),
            )

    gateway, spec = _gateway(OldObservationAdapter(), evidence_verifier=FreshVerifier())
    with pytest.raises(PermissionDecisionInvalid, match="observation"):
        gateway.lookup_provider_operation(
            tool_name="billing", tool_version="v2", action="charge",
            tool_spec_digest=_tool_spec_digest(spec),
            provider_operation_ref="provider-op:old-observation",
        )


def _evidence_replay_process_worker(database, barrier, queue):
    from aios_harness.provider_reconciliation import SQLiteEvidenceReplayStore
    store = SQLiteEvidenceReplayStore(database)
    try:
        barrier.wait(timeout=10)
        result = store.register_verified_evidence(
            evidence_digest="d" * 64, provider_operation_ref="provider-op:process-race",
            adapter_identity="adapter:process", verifier_identity="verifier:process",
            observed_at=datetime.now(timezone.utc), registered_at=datetime.now(timezone.utc),
        )
        queue.put(result)
    except Exception as exc:
        queue.put(("error", type(exc).__name__))
    finally:
        store.close()


def test_sqlite_evidence_replay_registry_survives_store_restart(tmp_path):
    from aios_harness.provider_reconciliation import SQLiteEvidenceReplayStore

    database = str(tmp_path / "evidence-replay.sqlite")
    now = datetime.now(timezone.utc)
    first = SQLiteEvidenceReplayStore(database)
    assert first.register_verified_evidence(
        evidence_digest="a" * 64, provider_operation_ref="provider-op:restart",
        adapter_identity="adapter:test", verifier_identity="verifier:test",
        observed_at=now, registered_at=now,
    )
    first.close()

    restarted = SQLiteEvidenceReplayStore(database)
    try:
        assert not restarted.register_verified_evidence(
            evidence_digest="a" * 64, provider_operation_ref="provider-op:restart",
            adapter_identity="adapter:test", verifier_identity="verifier:test",
            observed_at=now, registered_at=now,
        )
    finally:
        restarted.close()


def test_sqlite_evidence_replay_registry_serializes_two_instances(tmp_path):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier
    from aios_harness.provider_reconciliation import SQLiteEvidenceReplayStore

    database = str(tmp_path / "evidence-race.sqlite")
    stores = [SQLiteEvidenceReplayStore(database), SQLiteEvidenceReplayStore(database)]
    now = datetime.now(timezone.utc)
    barrier = Barrier(2)

    def register(store):
        barrier.wait()
        return store.register_verified_evidence(
            evidence_digest="b" * 64, provider_operation_ref="provider-op:race",
            adapter_identity="adapter:test", verifier_identity="verifier:test",
            observed_at=now, registered_at=now,
        )

    try:
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(register, stores))
        assert sorted(outcomes) == [False, True]
    finally:
        for store in stores:
            store.close()


def test_gateway_durable_replay_store_rejects_duplicate_after_reconstruction(tmp_path):
    from aios_harness.provider_reconciliation import EvidenceVerificationResult, ProviderEvidenceTrust, SQLiteEvidenceReplayStore

    class Verifier:
        def verify(self, observation):
            return EvidenceVerificationResult(
                ProviderEvidenceTrust.EXTERNALLY_VERIFIED, "verifier:test",
                datetime.now(timezone.utc), observation.evidence_digest,
                "provider-op:durable", observation.adapter_identity, observation.observed_at,
            )

    database = str(tmp_path / "gateway-replay.sqlite")
    store1 = SQLiteEvidenceReplayStore(database)
    gateway1, spec = _gateway(
        LookupAdapter(ProviderLookupResult(ProviderOperationOutcome.SUCCEEDED, evidence_ref="durable-evidence")),
        evidence_verifier=Verifier(), evidence_replay_store=store1,
    )
    kwargs = dict(tool_name="billing", tool_version="v2", action="charge",
                  tool_spec_digest=_tool_spec_digest(spec), provider_operation_ref="provider-op:durable")
    assert gateway1.lookup_provider_operation(**kwargs).evidence_trust is ProviderEvidenceTrust.EXTERNALLY_VERIFIED
    store1.close()

    store2 = SQLiteEvidenceReplayStore(database)
    gateway2, spec2 = _gateway(
        LookupAdapter(ProviderLookupResult(ProviderOperationOutcome.SUCCEEDED, evidence_ref="durable-evidence")),
        evidence_verifier=Verifier(), evidence_replay_store=store2,
    )
    try:
        with pytest.raises(PermissionDecisionInvalid, match="duplicate"):
            gateway2.lookup_provider_operation(
                **{**kwargs, "tool_spec_digest": _tool_spec_digest(spec2)}
            )
    finally:
        store2.close()

def test_sqlite_evidence_replay_store_persists_only_provider_reference_digest(tmp_path):
    import hashlib
    import sqlite3
    from aios_harness.provider_reconciliation import SQLiteEvidenceReplayStore

    database = str(tmp_path / "reference-digest.sqlite")
    reference = "provider-op:opaque-sensitive-reference"
    now = datetime.now(timezone.utc)
    store = SQLiteEvidenceReplayStore(database)
    try:
        assert store.register_verified_evidence(
            evidence_digest="c" * 64, provider_operation_ref=reference,
            adapter_identity="adapter:test", verifier_identity="verifier:test",
            observed_at=now, registered_at=now,
        )
    finally:
        store.close()

    connection = sqlite3.connect(database)
    try:
        row = connection.execute(
            "SELECT provider_operation_ref_digest FROM provider_evidence_replay_v2"
        ).fetchone()
        assert row == (hashlib.sha256(reference.encode("utf-8")).hexdigest(),)
        assert reference not in row[0]
    finally:
        connection.close()

def test_sqlite_evidence_replay_registry_serializes_independent_processes(tmp_path):
    import multiprocessing
    import pytest

    if "fork" not in multiprocessing.get_all_start_methods():
        pytest.skip("fork multiprocessing context is unavailable on this platform")
    context = multiprocessing.get_context("fork")
    database = str(tmp_path / "evidence-process-race.sqlite")
    barrier = context.Barrier(2)
    queue = context.Queue()
    processes = [
        context.Process(target=_evidence_replay_process_worker, args=(database, barrier, queue))
        for _ in range(2)
    ]
    for process in processes:
        process.start()
    outcomes = [queue.get(timeout=20) for _ in processes]
    for process in processes:
        process.join(timeout=20)
        if process.is_alive():
            process.terminate()
            process.join()
        assert process.exitcode == 0
    assert sorted(outcomes) == [False, True]


def test_sqlite_evidence_replay_store_database_failure_raises_not_success(tmp_path):
    from aios_harness.provider_reconciliation import SQLiteEvidenceReplayStore

    store = SQLiteEvidenceReplayStore(str(tmp_path / "closed-store.sqlite"))
    store.close()
    now = datetime.now(timezone.utc)
    with pytest.raises(Exception):
        store.register_verified_evidence(
            evidence_digest="e" * 64, provider_operation_ref="provider-op:failure",
            adapter_identity="adapter:test", verifier_identity="verifier:test",
            observed_at=now, registered_at=now,
        )



def test_sqlite_evidence_replay_registration_and_audit_event_commit_atomically(tmp_path):
    import sqlite3
    from aios_harness.provider_reconciliation import SQLiteEvidenceReplayStore

    database = str(tmp_path / "evidence-audit-atomic.sqlite")
    now = datetime.now(timezone.utc)
    store = SQLiteEvidenceReplayStore(database)
    try:
        connection = sqlite3.connect(database)
        try:
            connection.execute("""
                CREATE TRIGGER reject_evidence_audit
                BEFORE INSERT ON provider_evidence_replay_events
                BEGIN SELECT RAISE(ABORT, 'forced audit failure'); END
            """)
            connection.commit()
        finally:
            connection.close()

        with pytest.raises(Exception):
            store.register_verified_evidence(
                evidence_digest="f" * 64, provider_operation_ref="provider-op:audit-failure",
                adapter_identity="adapter:test", verifier_identity="verifier:test",
                observed_at=now, registered_at=now,
            )
        connection = sqlite3.connect(database)
        try:
            assert connection.execute(
                "SELECT COUNT(*) FROM provider_evidence_replay_v2 WHERE evidence_digest=?",
                ("f" * 64,),
            ).fetchone()[0] == 0
            assert connection.execute(
                "SELECT COUNT(*) FROM provider_evidence_replay_events WHERE evidence_digest=?",
                ("f" * 64,),
            ).fetchone()[0] == 0
        finally:
            connection.close()
    finally:
        store.close()


def test_sqlite_evidence_replay_audit_event_is_written_and_verified(tmp_path):
    from aios_harness.provider_reconciliation import SQLiteEvidenceReplayStore

    store = SQLiteEvidenceReplayStore(str(tmp_path / "evidence-audit.sqlite"))
    now = datetime.now(timezone.utc)
    try:
        assert store.register_verified_evidence(
            evidence_digest="1" * 64, provider_operation_ref="provider-op:audit",
            adapter_identity="adapter:test", verifier_identity="verifier:test",
            observed_at=now, registered_at=now,
        )
        events = store.list_audit_events()
        assert len(events) == 1
        assert events[0]["evidence_digest"] == "1" * 64
        assert events[0]["event_type"] == "provider.evidence_replay_registered"
        assert "provider-op:audit" not in events[0]["payload_json"]
    finally:
        store.close()


def test_sqlite_evidence_replay_audit_events_reject_mutation_and_tampering(tmp_path):
    import sqlite3
    from aios_harness.provider_reconciliation import SQLiteEvidenceReplayStore

    database = str(tmp_path / "evidence-audit-integrity.sqlite")
    store = SQLiteEvidenceReplayStore(database)
    now = datetime.now(timezone.utc)
    try:
        assert store.register_verified_evidence(
            evidence_digest="2" * 64, provider_operation_ref="provider-op:immutable",
            adapter_identity="adapter:test", verifier_identity="verifier:test",
            observed_at=now, registered_at=now,
        )
        with pytest.raises(sqlite3.DatabaseError):
            store._db.execute(
                "UPDATE provider_evidence_replay_events SET event_type='tampered'"
            )
        with pytest.raises(sqlite3.DatabaseError):
            store._db.execute("DELETE FROM provider_evidence_replay_events")
    finally:
        store.close()

    connection = sqlite3.connect(database)
    try:
        connection.execute("DROP TRIGGER provider_evidence_replay_events_no_update")
        connection.execute(
            "UPDATE provider_evidence_replay_events SET payload_json=?",
            ('{"evidence_digest":"changed"}',),
        )
        connection.commit()
    finally:
        connection.close()
    verifier = SQLiteEvidenceReplayStore(database)
    try:
        with pytest.raises(RuntimeError, match="integrity"):
            verifier.list_audit_events()
    finally:
        verifier.close()



def test_sqlite_evidence_replay_registry_is_permanently_immutable(tmp_path):
    import sqlite3
    from aios_harness.provider_reconciliation import SQLiteEvidenceReplayStore

    database = str(tmp_path / "evidence-permanent-retention.sqlite")
    store = SQLiteEvidenceReplayStore(database)
    now = datetime.now(timezone.utc)
    try:
        assert store.register_verified_evidence(
            evidence_digest="3" * 64, provider_operation_ref="provider-op:retain",
            adapter_identity="adapter:test", verifier_identity="verifier:test",
            observed_at=now, registered_at=now,
        )
        with pytest.raises(sqlite3.DatabaseError, match="immutable"):
            store._db.execute(
                "UPDATE provider_evidence_replay_v2 SET registered_at=?",
                (now.isoformat(),),
            )
        with pytest.raises(sqlite3.DatabaseError, match="retained permanently"):
            store._db.execute(
                "DELETE FROM provider_evidence_replay_v2 WHERE evidence_digest=?",
                ("3" * 64,),
            )
        assert store.register_verified_evidence(
            evidence_digest="3" * 64, provider_operation_ref="provider-op:retain",
            adapter_identity="adapter:test", verifier_identity="verifier:test",
            observed_at=now, registered_at=now,
        ) is False
    finally:
        store.close()


def test_sqlite_evidence_replay_registry_rejects_malformed_digest(tmp_path):
    from aios_harness.provider_reconciliation import SQLiteEvidenceReplayStore

    store = SQLiteEvidenceReplayStore(str(tmp_path / "evidence-invalid-digest.sqlite"))
    now = datetime.now(timezone.utc)
    try:
        with pytest.raises(ValueError, match="SHA-256"):
            store.register_verified_evidence(
                evidence_digest="not-a-digest", provider_operation_ref="provider-op:invalid",
                adapter_identity="adapter:test", verifier_identity="verifier:test",
                observed_at=now, registered_at=now,
            )
    finally:
        store.close()



def test_verifier_trust_policy_requires_durable_replay_store(tmp_path):
    from aios_harness.provider_reconciliation import (
        ProviderEvidenceTrust, ProviderVerifierTrustPolicy,
    )

    class Verifier:
        def verify(self, observation):
            raise AssertionError("constructor must reject before verification")

    policy = ProviderVerifierTrustPolicy("verifier:test")
    with pytest.raises(ValueError, match="durable evidence replay store"):
        _gateway(
            LookupAdapter(ProviderLookupResult(ProviderOperationOutcome.SUCCEEDED)),
            evidence_verifier=Verifier(),
            verifier_trust_policy=policy,
        )


def test_verifier_trust_policy_rejects_unapproved_trust_level(tmp_path):
    from aios_harness.provider_reconciliation import (
        EvidenceVerificationResult, ProviderEvidenceTrust,
        ProviderVerifierTrustPolicy, SQLiteEvidenceReplayStore,
    )

    class UnderqualifiedVerifier:
        def verify(self, observation):
            return EvidenceVerificationResult(
                trust=ProviderEvidenceTrust.PROVIDER_SIGNED,
                verifier_identity="verifier:test",
                verified_at=datetime.now(timezone.utc),
                evidence_digest=observation.evidence_digest,
                provider_operation_ref="provider-op:policy-deny",
                adapter_identity=observation.adapter_identity,
                observed_at=observation.observed_at,
            )

    store = SQLiteEvidenceReplayStore(str(tmp_path / "policy-deny.sqlite"))
    try:
        gateway, spec = _gateway(
            LookupAdapter(ProviderLookupResult(ProviderOperationOutcome.SUCCEEDED)),
            evidence_verifier=UnderqualifiedVerifier(),
            evidence_replay_store=store,
            verifier_trust_policy=ProviderVerifierTrustPolicy(
                "verifier:test",
                allowed_trust_levels=frozenset({ProviderEvidenceTrust.EXTERNALLY_VERIFIED}),
            ),
        )
        with pytest.raises(PermissionDecisionInvalid, match="not allowed by verifier policy"):
            gateway.lookup_provider_operation(
                tool_name="billing", tool_version="v2", action="charge",
                tool_spec_digest=_tool_spec_digest(spec),
                provider_operation_ref="provider-op:policy-deny",
            )
    finally:
        store.close()


def test_verifier_trust_policy_allows_only_explicitly_configured_level(tmp_path):
    from aios_harness.provider_reconciliation import (
        EvidenceVerificationResult, ProviderEvidenceTrust,
        ProviderVerifierTrustPolicy, SQLiteEvidenceReplayStore,
    )

    class ConfiguredVerifier:
        def verify(self, observation):
            return EvidenceVerificationResult(
                trust=ProviderEvidenceTrust.PROVIDER_SIGNED,
                verifier_identity="verifier:test",
                verified_at=datetime.now(timezone.utc),
                evidence_digest=observation.evidence_digest,
                provider_operation_ref="provider-op:policy-allow",
                adapter_identity=observation.adapter_identity,
                observed_at=observation.observed_at,
            )

    store = SQLiteEvidenceReplayStore(str(tmp_path / "policy-allow.sqlite"))
    try:
        gateway, spec = _gateway(
            LookupAdapter(ProviderLookupResult(ProviderOperationOutcome.SUCCEEDED)),
            evidence_verifier=ConfiguredVerifier(),
            evidence_replay_store=store,
            verifier_trust_policy=ProviderVerifierTrustPolicy(
                "verifier:test",
                allowed_trust_levels=frozenset({ProviderEvidenceTrust.PROVIDER_SIGNED}),
            ),
        )
        result = gateway.lookup_provider_operation(
            tool_name="billing", tool_version="v2", action="charge",
            tool_spec_digest=_tool_spec_digest(spec),
            provider_operation_ref="provider-op:policy-allow",
        )
        assert result.evidence_trust is ProviderEvidenceTrust.PROVIDER_SIGNED
    finally:
        store.close()


def test_verifier_trust_policy_rejects_identity_conflict(tmp_path):
    from aios_harness.provider_reconciliation import (
        ProviderVerifierTrustPolicy, SQLiteEvidenceReplayStore,
    )

    class Verifier:
        def verify(self, observation):
            raise AssertionError("constructor must reject conflicting identity")

    store = SQLiteEvidenceReplayStore(str(tmp_path / "policy-conflict.sqlite"))
    try:
        registry = ToolRegistry()
        adapter = LookupAdapter()
        spec = ToolSpec(
            "billing", "v2", "charge",
            {"type": "object", "properties": {}, "additionalProperties": False},
            side_effect_class=SideEffectClass.CONSEQUENTIAL,
        )
        registry.register(spec, adapter)
        with pytest.raises(ValueError, match="conflicts"):
            ToolGateway(
                registry, AllowAll(), evidence_verifier=Verifier(),
                evidence_replay_store=store,
                expected_verifier_identity="verifier:other",
                verifier_trust_policy=ProviderVerifierTrustPolicy("verifier:test"),
            )
    finally:
        store.close()


def test_verifier_trust_policy_requires_durable_replay_store(tmp_path):
    policy = ProviderVerifierTrustPolicy("verifier:test")
    class Verifier:
        def verify(self, observation):
            raise AssertionError("constructor must reject missing durable store first")

    with pytest.raises(ValueError, match="durable evidence replay store"):
        _gateway(
            LookupAdapter(), evidence_verifier=Verifier(),
            verifier_trust_policy=policy,
        )


def test_verifier_trust_policy_requires_verifier():
    policy = ProviderVerifierTrustPolicy("verifier:test")
    with pytest.raises(ValueError, match="requires evidence_verifier"):
        _gateway(LookupAdapter(), verifier_trust_policy=policy)


def test_verifier_trust_policy_rejects_adapter_attested_level(tmp_path):
    from aios_harness.provider_reconciliation import EvidenceVerificationResult

    class AdapterAttestedVerifier:
        def verify(self, observation):
            return EvidenceVerificationResult(
                trust=ProviderEvidenceTrust.ADAPTER_ATTESTED,
                verifier_identity="verifier:test",
                verified_at=datetime.now(timezone.utc),
                evidence_digest=observation.evidence_digest,
                provider_operation_ref="provider-op:policy",
                adapter_identity=observation.adapter_identity,
                observed_at=observation.observed_at,
            )

    store = SQLiteEvidenceReplayStore(str(tmp_path / "policy-replay.sqlite"))
    try:
        policy = ProviderVerifierTrustPolicy(
            "verifier:test",
            allowed_trust_levels=frozenset({ProviderEvidenceTrust.EXTERNALLY_VERIFIED}),
        )
        gateway, spec = _gateway(
            LookupAdapter(ProviderLookupResult(ProviderOperationOutcome.SUCCEEDED)),
            evidence_verifier=AdapterAttestedVerifier(),
            evidence_replay_store=store,
            verifier_trust_policy=policy,
        )
        with pytest.raises(PermissionDecisionInvalid, match="not allowed"):
            gateway.lookup_provider_operation(
                tool_name="billing", tool_version="v2", action="charge",
                tool_spec_digest=_tool_spec_digest(spec),
                provider_operation_ref="provider-op:policy",
            )
    finally:
        store.close()


def test_verifier_trust_policy_allows_only_configured_identity(tmp_path):
    from aios_harness.provider_reconciliation import EvidenceVerificationResult

    class WrongIdentityVerifier:
        def verify(self, observation):
            return EvidenceVerificationResult(
                trust=ProviderEvidenceTrust.EXTERNALLY_VERIFIED,
                verifier_identity="verifier:untrusted",
                verified_at=datetime.now(timezone.utc),
                evidence_digest=observation.evidence_digest,
                provider_operation_ref="provider-op:policy-identity",
                adapter_identity=observation.adapter_identity,
                observed_at=observation.observed_at,
            )

    store = SQLiteEvidenceReplayStore(str(tmp_path / "policy-identity.sqlite"))
    try:
        policy = ProviderVerifierTrustPolicy("verifier:test")
        gateway, spec = _gateway(
            LookupAdapter(ProviderLookupResult(ProviderOperationOutcome.SUCCEEDED)),
            evidence_verifier=WrongIdentityVerifier(),
            evidence_replay_store=store,
            verifier_trust_policy=policy,
        )
        with pytest.raises(PermissionDecisionInvalid, match="identity"):
            gateway.lookup_provider_operation(
                tool_name="billing", tool_version="v2", action="charge",
                tool_spec_digest=_tool_spec_digest(spec),
                provider_operation_ref="provider-op:policy-identity",
            )
    finally:
        store.close()
