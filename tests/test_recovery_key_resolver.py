from __future__ import annotations

import pytest

from aios_harness.recovery import (
    HMACSHA256RecordProtector,
    PreparedCallRecordKeyResolver,
    RecoveryKeyUnavailable,
    RecoveryProtectionError,
    StaticPreparedCallRecordKeyResolver,
    _resolve_recovery_verifier,
)


def test_static_resolver_resolves_exact_historical_key_versions():
    key_a = HMACSHA256RecordProtector(b"recovery-key-version-a-material-32!!", key_id="recovery:a")
    key_b = HMACSHA256RecordProtector(b"recovery-key-version-b-material-32!!", key_id="recovery:b")
    resolver = StaticPreparedCallRecordKeyResolver({
        key_a.key_id: key_a,
        key_b.key_id: key_b,
    })

    assert _resolve_recovery_verifier(resolver, "recovery:a") is key_a
    assert _resolve_recovery_verifier(resolver, "recovery:b") is key_b


def test_static_resolver_does_not_fall_back_to_active_or_other_key():
    active = HMACSHA256RecordProtector(b"recovery-active-key-material-32-bytes!!", key_id="recovery:active")
    historical = HMACSHA256RecordProtector(b"recovery-historical-key-material-32!!", key_id="recovery:old")
    resolver = StaticPreparedCallRecordKeyResolver({active.key_id: active})

    with pytest.raises(RecoveryKeyUnavailable, match="recovery:old"):
        _resolve_recovery_verifier(resolver, historical.key_id)


def test_static_resolver_rejects_mapping_key_that_disagrees_with_verifier_identity():
    verifier = HMACSHA256RecordProtector(b"recovery-key-material-for-mismatch-32!!", key_id="recovery:actual")

    with pytest.raises(RecoveryProtectionError, match="exact verifier key IDs"):
        StaticPreparedCallRecordKeyResolver({"recovery:claimed": verifier})


def test_custom_resolver_result_is_checked_against_requested_key_id():
    actual = HMACSHA256RecordProtector(b"recovery-key-material-custom-resolver!!", key_id="recovery:actual")

    class IncorrectResolver:
        def resolve(self, key_id: str):
            return actual

    with pytest.raises(RecoveryKeyUnavailable, match="identity mismatch"):
        _resolve_recovery_verifier(IncorrectResolver(), "recovery:requested")


def test_resolver_contract_supports_read_only_verifiers():
    class ReadOnlyVerifier:
        key_id = "recovery:readonly"

        def verify(self, canonical_payload: bytes, authenticator: bytes) -> bool:
            return canonical_payload == b"payload" and authenticator == b"valid"

    class Resolver:
        def resolve(self, key_id: str):
            assert key_id == "recovery:readonly"
            return ReadOnlyVerifier()

    resolver: PreparedCallRecordKeyResolver = Resolver()
    verifier = _resolve_recovery_verifier(resolver, "recovery:readonly")

    assert verifier.verify(b"payload", b"valid")
    assert not hasattr(verifier, "protect")

def test_static_resolver_is_immutable_and_detached_from_caller_mapping():
    key_a = HMACSHA256RecordProtector(
        b"recovery-key-version-a-material-32!!", key_id="recovery:a"
    )
    key_b = HMACSHA256RecordProtector(
        b"recovery-key-version-b-material-32!!", key_id="recovery:b"
    )
    supplied = {key_a.key_id: key_a}
    resolver = StaticPreparedCallRecordKeyResolver(supplied)

    supplied[key_b.key_id] = key_b
    supplied[key_a.key_id] = key_b

    assert resolver.resolve(key_a.key_id) is key_a
    with pytest.raises(RecoveryKeyUnavailable, match="recovery:b"):
        resolver.resolve(key_b.key_id)
    with pytest.raises(TypeError):
        resolver._verifiers[key_b.key_id] = key_b
