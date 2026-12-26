from __future__ import annotations

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

from kee.transparency_keys import (
    StaticTransparencyLogKeyRegistry,
    TransparencyLogKeyError,
    TransparencyLogKeyRecord,
)


def pub(seed: bytes) -> bytes:
    return Ed25519PrivateKey.from_private_bytes(seed * 32).public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def record(key_id="key-v1", seed=b"1", **kwargs):
    kwargs.setdefault("not_before", "2026-01-01T00:00:00Z")
    return TransparencyLogKeyRecord(
        log_id="log-prod", key_id=key_id, public_key=pub(seed), **kwargs,
    )


def test_registry_resolves_active_pinned_key_and_supports_rotation_overlap():
    registry = StaticTransparencyLogKeyRegistry([
        record("key-v1", b"1", not_after="2027-01-01T00:00:00Z"),
        record("key-v2", b"2", not_before="2026-12-01T00:00:00Z"),
    ])
    assert registry.resolve(
        log_id="log-prod", key_id="key-v1", issued_at="2026-12-26T10:00:00Z"
    ) == pub(b"1")
    assert registry.resolve(
        log_id="log-prod", key_id="key-v2", issued_at="2026-12-26T10:00:00Z"
    ) == pub(b"2")


def test_registry_rejects_unknown_expired_and_revoked_keys():
    registry = StaticTransparencyLogKeyRegistry([
        record("old", b"1", not_after="2026-06-01T00:00:00Z"),
        record("revoked", b"2", revoked_at="2026-12-20T00:00:00Z"),
    ])
    with pytest.raises(TransparencyLogKeyError, match="not pinned"):
        registry.resolve(log_id="log-prod", key_id="unknown",
                         issued_at="2026-12-26T00:00:00Z")
    with pytest.raises(TransparencyLogKeyError, match="expired"):
        registry.resolve(log_id="log-prod", key_id="old",
                         issued_at="2026-12-26T00:00:00Z")
    with pytest.raises(TransparencyLogKeyError, match="revoked"):
        registry.resolve(log_id="log-prod", key_id="revoked",
                         issued_at="2026-12-19T00:00:00Z")


def test_registry_rejects_invalid_time_window_and_reused_key_material():
    with pytest.raises(TransparencyLogKeyError, match="precedes"):
        StaticTransparencyLogKeyRegistry([
            record("bad", b"1", not_after="2025-01-01T00:00:00Z")
        ])
    with pytest.raises(TransparencyLogKeyError, match="reused"):
        StaticTransparencyLogKeyRegistry([
            record("key-v1", b"1"), record("key-v2", b"1")
        ])


def test_registry_rejects_unknown_identity_and_pre_validity_receipt():
    registry = StaticTransparencyLogKeyRegistry([record()])
    with pytest.raises(TransparencyLogKeyError, match="not pinned"):
        registry.resolve(log_id="other-log", key_id="key-v1",
                         issued_at="2026-12-26T00:00:00Z")
    with pytest.raises(TransparencyLogKeyError, match="predates"):
        registry.resolve(log_id="log-prod", key_id="key-v1",
                         issued_at="2025-12-31T23:59:59Z")
