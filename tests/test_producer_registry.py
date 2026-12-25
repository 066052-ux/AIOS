from __future__ import annotations

import sqlite3

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from kee.anchor_keys import ProducerKeyRecord, ProducerKeyRegistryError
from kee.producer_registry import (
    ProducerKeyRegistryConflict,
    SQLiteProducerKeyRegistry,
)


def public(seed: bytes) -> bytes:
    return Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def record(*, tenant="tenant-a", producer="producer-a", key_id="key-1",
           seed=bytes(range(32)), not_before="2026-01-01T00:00:00Z",
           not_after=None, revoked_at=None):
    return ProducerKeyRecord(
        tenant_id=tenant, producer_id=producer, key_id=key_id,
        public_key=public(seed), not_before=not_before,
        not_after=not_after, revoked_at=revoked_at,
    )


def test_durable_registry_resolves_after_reopen_and_is_tenant_scoped(tmp_path):
    path = tmp_path / "registry.db"
    registry = SQLiteProducerKeyRegistry(path)
    registry.register(record())
    registry.register(record(tenant="tenant-b", seed=bytes(reversed(range(32)))))
    reopened = SQLiteProducerKeyRegistry(path)
    assert reopened.resolve(
        tenant_id="tenant-a", producer_id="producer-a", key_id="key-1",
        at_time="2026-12-26T00:00:00Z",
    ) == public(bytes(range(32)))
    assert reopened.resolve(
        tenant_id="tenant-b", producer_id="producer-a", key_id="key-1",
        at_time="2026-12-26T00:00:00Z",
    ) == public(bytes(reversed(range(32))))
    with pytest.raises(ProducerKeyRegistryError, match="not registered"):
        reopened.resolve(
            tenant_id="tenant-c", producer_id="producer-a", key_id="key-1",
            at_time="2026-12-26T00:00:00Z",
        )


def test_registry_registration_is_idempotent_but_identity_is_immutable(tmp_path):
    registry = SQLiteProducerKeyRegistry(tmp_path / "registry.db")
    item = record()
    registry.register(item)
    registry.register(item)
    with pytest.raises(ProducerKeyRegistryConflict, match="different data"):
        registry.register(record(seed=bytes(reversed(range(32)))))


def test_revocation_is_durable_one_way_and_idempotent(tmp_path):
    path = tmp_path / "registry.db"
    registry = SQLiteProducerKeyRegistry(path)
    registry.register(record())
    registry.revoke(
        tenant_id="tenant-a", producer_id="producer-a", key_id="key-1",
        revoked_at="2026-12-01T00:00:00Z",
    )
    registry.revoke(
        tenant_id="tenant-a", producer_id="producer-a", key_id="key-1",
        revoked_at="2026-12-01T00:00:00Z",
    )
    reopened = SQLiteProducerKeyRegistry(path)
    with pytest.raises(ProducerKeyRegistryError, match="revoked"):
        reopened.resolve(
            tenant_id="tenant-a", producer_id="producer-a", key_id="key-1",
            at_time="2026-12-02T00:00:00Z",
        )
    with pytest.raises(ProducerKeyRegistryConflict, match="already been revoked"):
        reopened.revoke(
            tenant_id="tenant-a", producer_id="producer-a", key_id="key-1",
            revoked_at="2026-12-03T00:00:00Z",
        )


def test_rotation_overlap_survives_registry_restart(tmp_path):
    path = tmp_path / "registry.db"
    registry = SQLiteProducerKeyRegistry(path)
    old = record(key_id="old-key")
    new = record(key_id="new-key", seed=bytes(reversed(range(32))))
    registry.register(old)
    registry.register(new)
    reopened = SQLiteProducerKeyRegistry(path)
    for item in (old, new):
        assert reopened.resolve(
            tenant_id=item.tenant_id, producer_id=item.producer_id,
            key_id=item.key_id, at_time="2026-12-26T00:00:00Z",
        ) == item.public_key


def test_private_material_is_never_accepted_or_stored(tmp_path):
    path = tmp_path / "registry.db"
    registry = SQLiteProducerKeyRegistry(path)
    item = record()
    registry.register(item)
    with sqlite3.connect(path) as db:
        columns = {row[1] for row in db.execute(
            "PRAGMA table_info(kee_producer_keys)"
        ).fetchall()}
    assert "private_key" not in columns
    assert "private_seed" not in columns
    assert item.public_key in path.read_bytes()
    assert bytes(range(32)) not in path.read_bytes()


def test_registry_rejects_in_memory_database(tmp_path):
    with pytest.raises(ValueError, match="file-backed"):
        SQLiteProducerKeyRegistry(":memory:")
