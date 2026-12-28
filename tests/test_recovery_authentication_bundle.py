from __future__ import annotations

from dataclasses import FrozenInstanceError

import pytest

from aios_harness.authentication import (
    PreparedAuthenticationArtifact,
    PreparedAuthenticationBundle,
)


def _artifact(purpose: str = "record") -> PreparedAuthenticationArtifact:
    return PreparedAuthenticationArtifact(
        purpose=purpose,
        key_id="kms:recovery:v1",
        canonical_payload=b"canonical",
        authenticator=b"signature",
    )


def test_prepared_authentication_bundle_accepts_complete_immutable_artifacts():
    bundle = PreparedAuthenticationBundle(
        record_id="recovery:one",
        expected_version=3,
        reserved_event_id=41,
        key_id="kms:recovery:v1",
        artifacts=(_artifact("record"), _artifact("event")),
    )

    assert bundle.record_id == "recovery:one"
    assert bundle.expected_version == 3
    assert bundle.reserved_event_id == 41
    assert tuple(item.purpose for item in bundle.artifacts) == ("record", "event")
    with pytest.raises(FrozenInstanceError):
        bundle.reserved_event_id = 42


@pytest.mark.parametrize("reserved_event_id", [0, -1, True, "4"])
def test_prepared_authentication_bundle_rejects_invalid_event_reservation(reserved_event_id):
    with pytest.raises(ValueError, match="reserved_event_id"):
        PreparedAuthenticationBundle(
            record_id="recovery:one",
            expected_version=None,
            reserved_event_id=reserved_event_id,
            key_id="kms:recovery:v1",
            artifacts=(_artifact(),),
        )


def test_prepared_authentication_bundle_rejects_artifact_key_mismatch():
    wrong_key = PreparedAuthenticationArtifact(
        purpose="event",
        key_id="kms:recovery:v2",
        canonical_payload=b"canonical",
        authenticator=b"signature",
    )
    with pytest.raises(ValueError, match="bundle key_id"):
        PreparedAuthenticationBundle(
            record_id="recovery:one",
            expected_version=1,
            reserved_event_id=2,
            key_id="kms:recovery:v1",
            artifacts=(wrong_key,),
        )


def test_prepared_authentication_bundle_rejects_duplicate_artifact_purposes():
    with pytest.raises(ValueError, match="purposes must be unique"):
        PreparedAuthenticationBundle(
            record_id="recovery:one",
            expected_version=1,
            reserved_event_id=2,
            key_id="kms:recovery:v1",
            artifacts=(_artifact("event"), _artifact("event")),
        )


def test_prepared_authentication_artifact_rejects_empty_authentication_material():
    with pytest.raises(ValueError, match="authenticator"):
        PreparedAuthenticationArtifact(
            purpose="record",
            key_id="kms:recovery:v1",
            canonical_payload=b"canonical",
            authenticator=b"",
        )


def test_static_local_verifier_registry_resolves_exact_key_without_fallback():
    from aios_harness.authentication import StaticLocalPreparedCallVerifierResolver

    class Verifier:
        key_id = "kms:recovery:v1"

        def verify(self, canonical_payload: bytes, authenticator: bytes) -> bool:
            return canonical_payload == b"payload" and authenticator == b"signature"

    verifier = Verifier()
    resolver = StaticLocalPreparedCallVerifierResolver({verifier.key_id: verifier})

    assert resolver.resolve_local(verifier.key_id) is verifier
    assert resolver.resolve_local(verifier.key_id).verify(b"payload", b"signature")
    with pytest.raises(KeyError, match="unavailable"):
        resolver.resolve_local("kms:recovery:missing")


def test_static_local_verifier_registry_rejects_key_identity_mismatch():
    from aios_harness.authentication import StaticLocalPreparedCallVerifierResolver

    class Verifier:
        key_id = "kms:recovery:actual"

        def verify(self, canonical_payload: bytes, authenticator: bytes) -> bool:
            return False

    with pytest.raises(ValueError, match="exact key identities"):
        StaticLocalPreparedCallVerifierResolver({"kms:recovery:claimed": Verifier()})


def test_static_local_verifier_registry_is_immutable_after_construction():
    from aios_harness.authentication import StaticLocalPreparedCallVerifierResolver

    class Verifier:
        def __init__(self, key_id: str):
            self.key_id = key_id

        def verify(self, canonical_payload: bytes, authenticator: bytes) -> bool:
            return True

    first = Verifier("kms:recovery:v1")
    second = Verifier("kms:recovery:v2")
    supplied = {first.key_id: first}
    resolver = StaticLocalPreparedCallVerifierResolver(supplied)

    supplied[second.key_id] = second
    supplied[first.key_id] = second

    assert resolver.resolve_local(first.key_id) is first
    with pytest.raises(KeyError, match="unavailable"):
        resolver.resolve_local(second.key_id)
    with pytest.raises(TypeError):
        resolver._verifiers[second.key_id] = second
