from __future__ import annotations

from datetime import datetime, timezone
from hashlib import sha256

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from kee.anchor_protocol import canonical_json
from kee.trust_chain import (
    ITA_AUTHORIZATION_PROTOCOL,
    RootOfRootsTrustAnchor,
    TrustChainError,
    ita_authorization_signing_digest,
    root_of_roots_digest,
    verify_ita_authority_authorization,
)


def key(seed: int):
    private = Ed25519PrivateKey.from_private_bytes(bytes([seed]) * 32)
    public = private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return private, public


def fixture():
    root_a, pub_a = key(0x41)
    root_b, pub_b = key(0x42)
    ita_private, ita_public = key(0x51)
    root_keys = {"root-a": pub_a, "root-b": pub_b}
    anchor = RootOfRootsTrustAnchor(
        root_id="root-prod", generation=3, keys=root_keys,
        threshold=2, minimum_threshold=2,
        pinned_sha256=root_of_roots_digest(root_keys),
    )
    authorization = {
        "protocol": ITA_AUTHORIZATION_PROTOCOL,
        "ita_id": "ita-prod",
        "authority_key_id": "ita-key-v3",
        "public_key": ita_public.hex(),
        "not_before": "2026-01-01T00:00:00Z",
        "not_after": "2027-01-01T00:00:00Z",
        "revoked_at": None,
        "scope_id": "production",
        "root_generation": 3,
        "root_sha256": anchor.pinned_sha256,
    }
    message = ita_authorization_signing_digest(authorization)
    signatures = [
        {"root_signer_id": "root-a", "signature": root_a.sign(message).hex()},
        {"root_signer_id": "root-b", "signature": root_b.sign(message).hex()},
    ]
    return anchor, authorization, signatures, ita_public


def test_ita_authorization_requires_external_root_anchor_and_threshold():
    anchor, authorization, signatures, ita_public = fixture()
    verified = verify_ita_authority_authorization(
        authorization, signatures, trust_anchor=anchor,
        expected_ita_id="ita-prod", expected_authority_key_id="ita-key-v3",
        required_scope_id="production", verification_time="2026-12-26T12:00:00Z",
    )
    assert verified.public_key == ita_public
    assert verified.root_generation == 3
    assert verified.root_sha256 == anchor.pinned_sha256


def test_ita_authorization_rejects_unpinned_or_mismatched_root():
    anchor, authorization, signatures, _ = fixture()
    changed = dict(authorization, root_sha256="0" * 64)
    with pytest.raises(TrustChainError, match="pinned Root-of-Roots"):
        verify_ita_authority_authorization(
            changed, signatures, trust_anchor=anchor,
            expected_ita_id="ita-prod", expected_authority_key_id="ita-key-v3",
            required_scope_id="production", verification_time="2026-12-26T12:00:00Z",
        )


def test_ita_authorization_rejects_insufficient_or_unknown_signers():
    anchor, authorization, signatures, _ = fixture()
    with pytest.raises(TrustChainError, match="insufficient"):
        verify_ita_authority_authorization(
            authorization, signatures[:1], trust_anchor=anchor,
            expected_ita_id="ita-prod", expected_authority_key_id="ita-key-v3",
            required_scope_id="production", verification_time="2026-12-26T12:00:00Z",
        )
    unknown = [signatures[0], {"root_signer_id": "unknown", "signature": signatures[1]["signature"]}]
    with pytest.raises(TrustChainError, match="unknown Root-of-Roots"):
        verify_ita_authority_authorization(
            authorization, unknown, trust_anchor=anchor,
            expected_ita_id="ita-prod", expected_authority_key_id="ita-key-v3",
            required_scope_id="production", verification_time="2026-12-26T12:00:00Z",
        )


def test_ita_authorization_rejects_duplicate_signers_and_wrong_scope():
    anchor, authorization, signatures, _ = fixture()
    duplicate = [signatures[0], dict(signatures[0])]
    with pytest.raises(TrustChainError, match="duplicate"):
        verify_ita_authority_authorization(
            authorization, duplicate, trust_anchor=anchor,
            expected_ita_id="ita-prod", expected_authority_key_id="ita-key-v3",
            required_scope_id="production", verification_time="2026-12-26T12:00:00Z",
        )
    with pytest.raises(TrustChainError, match="scope mismatch"):
        verify_ita_authority_authorization(
            authorization, signatures, trust_anchor=anchor,
            expected_ita_id="ita-prod", expected_authority_key_id="ita-key-v3",
            required_scope_id="restricted", verification_time="2026-12-26T12:00:00Z",
        )


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"not_before": "2026-12-27T00:00:00Z"}, "not yet valid"),
        ({"not_after": "2026-12-26T12:00:00Z"}, "expired"),
        ({"revoked_at": "2026-12-26T11:59:59Z"}, "revoked"),
    ],
)
def test_ita_authorization_enforces_key_lifecycle(changes, message):
    anchor, authorization, signatures, _ = fixture()
    changed = dict(authorization, **changes)
    # Re-sign changed authorization with the two root keys.
    root_a, _ = key(0x41)
    root_b, _ = key(0x42)
    digest = ita_authorization_signing_digest(changed)
    signed = [
        {"root_signer_id": "root-a", "signature": root_a.sign(digest).hex()},
        {"root_signer_id": "root-b", "signature": root_b.sign(digest).hex()},
    ]
    with pytest.raises(TrustChainError, match=message):
        verify_ita_authority_authorization(
            changed, signed, trust_anchor=anchor,
            expected_ita_id="ita-prod", expected_authority_key_id="ita-key-v3",
            required_scope_id="production", verification_time="2026-12-26T12:00:00Z",
        )


def test_root_anchor_rejects_digest_mismatch_key_reuse_and_bad_threshold():
    _, pub_a = key(0x41)
    _, pub_b = key(0x42)
    with pytest.raises(TrustChainError, match="digest mismatch"):
        RootOfRootsTrustAnchor("root-prod", 1, {"a": pub_a}, 1, "0" * 64)
    with pytest.raises(TrustChainError, match="key material must be unique"):
        root_of_roots_digest({"a": pub_a, "b": pub_a})
    with pytest.raises(TrustChainError, match="threshold exceeds"):
        RootOfRootsTrustAnchor("root-prod", 1, {"a": pub_a}, 2, root_of_roots_digest({"a": pub_a}))


def test_ita_authorization_canonical_bytes_reject_whitespace_and_duplicate_json_keys():
    anchor, authorization, signatures, _ = fixture()
    raw = canonical_json(authorization)
    verified = verify_ita_authority_authorization(
        raw, signatures, trust_anchor=anchor,
        expected_ita_id="ita-prod", expected_authority_key_id="ita-key-v3",
        required_scope_id="production", verification_time="2026-12-26T12:00:00Z",
    )
    assert verified.ita_id == "ita-prod"
    with pytest.raises(TrustChainError, match="not canonical"):
        verify_ita_authority_authorization(
            raw + b" ", signatures, trust_anchor=anchor,
            expected_ita_id="ita-prod", expected_authority_key_id="ita-key-v3",
            required_scope_id="production", verification_time="2026-12-26T12:00:00Z",
        )
    duplicate = raw.replace(b'"ita_id":"ita-prod"', b'"ita_id":"ita-prod","ita_id":"attacker"')
    with pytest.raises(TrustChainError, match="invalid ITA authorization JSON"):
        verify_ita_authority_authorization(
            duplicate, signatures, trust_anchor=anchor,
            expected_ita_id="ita-prod", expected_authority_key_id="ita-key-v3",
            required_scope_id="production", verification_time="2026-12-26T12:00:00Z",
        )
