from __future__ import annotations

import json

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest

from kee.anchor_protocol import canonical_json
from kee.trust_authority_bundle import (
    TRUST_BUNDLE_PROTOCOL,
    TrustBundleError,
    TrustBundleSignatureError,
    parse_trust_state_bundle,
    trust_state_bundle_digest,
    trust_state_bundle_signing_digest,
    validate_trust_state_bundle,
    verify_trust_state_bundle,
)


def bundle(generation=1, previous=None):
    return {
        "protocol": TRUST_BUNDLE_PROTOCOL,
        "schema_version": 1,
        "ita_id": "ita-prod",
        "authority_key_id": "ita-key-v1",
        "generation": generation,
        "previous_bundle_sha256": previous,
        "root_of_roots_generation": 1,
        "root_of_roots_sha256": "11" * 32,
        "approver_root_generation": 1,
        "approver_root_sha256": "22" * 32,
        "policy_id": "policy-prod",
        "policy_sequence": 1,
        "policy_sha256": "33" * 32,
        "log_key_registry_sha256": "44" * 32,
        "arca_id": "arca-prod",
        "arca_key_id": "arca-key-v1",
        "arca_epoch": 1,
        "arca_manifest_sha256": "55" * 32,
        "arca_publication_evidence_sha256": "66" * 32,
        "issued_at": "2026-12-26T10:00:00Z",
        "expires_at": "2027-01-26T10:00:00Z",
        "scope": {
            "scope_id": "tenant-prod",
            "complete": True,
            "tenant_streams": [
                {"tenant_ref": "tenant-a", "stream_ref": "stream-a"}
            ],
        },
        "algorithms": {
            "digest": "SHA-256",
            "signature": "Ed25519",
            "canonicalization": "kee-canonical-json-v1",
        },
        "revocations": [],
        "audit_change_sha256": "77" * 32,
    }


def signer():
    private = Ed25519PrivateKey.from_private_bytes(b"\x91" * 32)
    public = private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return private, public


def signed(value, private):
    return private.sign(trust_state_bundle_signing_digest(value)).hex()


def verify(value, signature, public, **kwargs):
    return verify_trust_state_bundle(
        value, signature,
        expected_ita_id="ita-prod",
        expected_authority_key_id="ita-key-v1",
        pinned_authority_public_key=public,
        verification_time="2026-12-26T11:00:00Z",
        **kwargs,
    )


def test_f7e_a_fixed_digest_and_signing_vectors():
    value = bundle()
    assert len(canonical_json(value)) == 1267
    assert trust_state_bundle_digest(value) == (
        "3c6094a854fbc4539e4ce0263f22978b5773f0be4e83807cb8f0afb51b833054"
    )
    assert trust_state_bundle_signing_digest(value).hex() == (
        "9913a44524d66b8e3c95621d7437c8efdbb30efb6be984564015bf84ddcf7b2a"
    )


def test_canonical_json_round_trip_and_strict_parser():
    value = bundle()
    raw = canonical_json(value)
    assert parse_trust_state_bundle(raw) == value
    assert parse_trust_state_bundle(raw.decode("utf-8")) == value
    with pytest.raises(TrustBundleError, match="not canonical"):
        parse_trust_state_bundle(json.dumps(value, indent=2))
    duplicate_key_json = raw.decode().replace(
        '"schema_version":1,', '"schema_version":1,"schema_version":1,'
    )
    with pytest.raises(TrustBundleError, match="duplicate JSON key"):
        parse_trust_state_bundle(duplicate_key_json)


def test_signed_bundle_verifies_against_out_of_band_authority_key():
    value = bundle()
    private, public = signer()
    verified = verify(value, signed(value, private), public)
    assert verified.ita_id == "ita-prod"
    assert verified.generation == 1
    assert verified.bundle_sha256 == trust_state_bundle_digest(value)
    assert verified.root_of_roots_sha256 == "11" * 32
    assert verified.approver_root_sha256 == "22" * 32
    assert verified.policy_sha256 == "33" * 32
    assert verified.arca_manifest_sha256 == "55" * 32
    assert verified.scope_complete is True


def test_signature_tampering_wrong_authority_and_key_id_fail_closed():
    value = bundle()
    private, public = signer()
    signature = signed(value, private)
    with pytest.raises(TrustBundleSignatureError, match="verification failed"):
        verify(value, "00" * 64, public)
    with pytest.raises(TrustBundleError, match="ITA identity"):
        verify({**value, "ita_id": "attacker"}, signature, public)
    with pytest.raises(TrustBundleError, match="authority key identity"):
        verify({**value, "authority_key_id": "other-key"}, signature, public)


def test_bundle_generation_and_predecessor_are_monotonic():
    first = bundle()
    first_digest = trust_state_bundle_digest(first)
    second = bundle(generation=2, previous=first_digest)
    private, public = signer()
    second_signature = signed(second, private)
    verified = verify(
        second, second_signature, public,
        previous_generation=1, previous_bundle_sha256=first_digest,
    )
    assert verified.generation == 2
    with pytest.raises(TrustBundleError, match="generation rollback or gap"):
        verify(second, second_signature, public)
    with pytest.raises(TrustBundleError, match="predecessor digest"):
        verify(
            second, second_signature, public,
            previous_generation=1, previous_bundle_sha256="ff" * 32,
        )
    with pytest.raises(TrustBundleError, match="generation rollback or gap"):
        verify(
            second, second_signature, public,
            previous_generation=3, previous_bundle_sha256=first_digest,
        )


@pytest.mark.parametrize("now,match", [
    ("2026-12-25T00:00:00Z", "not yet valid"),
    ("2027-01-27T00:00:00Z", "expired"),
])
def test_bundle_validity_window_is_enforced(now, match):
    value = bundle()
    private, public = signer()
    with pytest.raises(TrustBundleError, match=match):
        verify_trust_state_bundle(
            value, signed(value, private),
            expected_ita_id="ita-prod",
            expected_authority_key_id="ita-key-v1",
            pinned_authority_public_key=public,
            verification_time=now,
        )


def test_exact_schema_algorithms_scope_and_revocation_order_are_enforced():
    value = bundle()
    value["unexpected"] = True
    with pytest.raises(TrustBundleError, match="exact schema"):
        validate_trust_state_bundle(value)

    value = bundle()
    value["algorithms"]["signature"] = "RSA"
    with pytest.raises(TrustBundleError, match="algorithm profile"):
        validate_trust_state_bundle(value)

    value = bundle()
    value["scope"]["tenant_streams"].append(
        {"tenant_ref": "tenant-a", "stream_ref": "stream-0"}
    )
    with pytest.raises(TrustBundleError, match="must be sorted"):
        validate_trust_state_bundle(value)

    value = bundle()
    value["revocations"] = [
        {"object_type": "ita_authority_key", "object_id": "ita-key-v1",
         "revoked_at": "2026-12-26T10:00:00Z", "reason_sha256": "99" * 32},
        {"object_type": "approver_key", "object_id": "approver-a",
         "revoked_at": "2026-12-26T10:00:00Z", "reason_sha256": "88" * 32},
    ]
    with pytest.raises(TrustBundleError, match="must be sorted"):
        validate_trust_state_bundle(value)


def test_bool_cannot_be_used_as_integer_and_revocation_types_fail_closed():
    value = bundle()
    value["schema_version"] = True
    with pytest.raises(TrustBundleError, match="schema version"):
        validate_trust_state_bundle(value)

    value = bundle()
    value["revocations"] = [
        {"object_type": [], "object_id": "key",
         "revoked_at": "2026-12-26T10:00:00Z", "reason_sha256": "aa" * 32}
    ]
    with pytest.raises(TrustBundleError, match="object_type"):
        validate_trust_state_bundle(value)


def test_timestamp_format_is_strict_and_fractional_seconds_are_supported():
    value = bundle()
    value["issued_at"] = "2026-12-26T10:00:00.123456Z"
    value["expires_at"] = "2027-01-26T10:00:00.000001Z"
    validate_trust_state_bundle(value)
    value["issued_at"] = "2026-12-26T10:00:00.1Z"
    with pytest.raises(TrustBundleError, match="canonical UTC"):
        validate_trust_state_bundle(value)
