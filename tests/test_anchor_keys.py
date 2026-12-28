import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from kee.anchor_keys import (
    ProducerKeyRecord,
    ProducerKeyRegistryError,
    StaticProducerKeyRegistry,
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
        tenant_id=tenant,
        producer_id=producer,
        key_id=key_id,
        public_key=public(seed),
        not_before=not_before,
        not_after=not_after,
        revoked_at=revoked_at,
    )


def test_registry_resolves_only_exact_tenant_producer_and_key_tuple():
    registry = StaticProducerKeyRegistry({
        ("tenant-a", "producer-a", "key-1"): record(),
        ("tenant-b", "producer-a", "key-1"): record(tenant="tenant-b", seed=bytes(reversed(range(32)))),
    })
    assert registry.resolve(
        tenant_id="tenant-a", producer_id="producer-a",
        key_id="key-1", at_time="2026-12-25T00:00:00Z",
    ) == public(bytes(range(32)))
    assert registry.resolve(
        tenant_id="tenant-b", producer_id="producer-a",
        key_id="key-1", at_time="2026-12-25T00:00:00Z",
    ) == public(bytes(reversed(range(32))))
    with pytest.raises(ProducerKeyRegistryError, match="not registered"):
        registry.resolve(
            tenant_id="tenant-c", producer_id="producer-a",
            key_id="key-1", at_time="2026-12-25T00:00:00Z",
        )


def test_key_validity_window_is_enforced():
    registry = StaticProducerKeyRegistry({
        ("tenant-a", "producer-a", "key-1"): record(
            not_before="2026-06-01T00:00:00Z",
            not_after="2027-01-01T00:00:00Z",
        )
    })
    with pytest.raises(ProducerKeyRegistryError, match="not yet valid"):
        registry.resolve(
            tenant_id="tenant-a", producer_id="producer-a",
            key_id="key-1", at_time="2026-05-31T23:59:59Z",
        )
    with pytest.raises(ProducerKeyRegistryError, match="validity period"):
        registry.resolve(
            tenant_id="tenant-a", producer_id="producer-a",
            key_id="key-1", at_time="2027-01-01T00:00:00Z",
        )


def test_revocation_is_enforced_at_and_after_revocation_time():
    registry = StaticProducerKeyRegistry({
        ("tenant-a", "producer-a", "key-1"): record(
            revoked_at="2026-12-01T00:00:00Z"
        )
    })
    assert registry.resolve(
        tenant_id="tenant-a", producer_id="producer-a",
        key_id="key-1", at_time="2026-11-30T23:59:59Z",
    ) == public(bytes(range(32)))
    with pytest.raises(ProducerKeyRegistryError, match="revoked"):
        registry.resolve(
            tenant_id="tenant-a", producer_id="producer-a",
            key_id="key-1", at_time="2026-12-01T00:00:00Z",
        )


def test_rotation_supports_overlapping_old_and_new_keys():
    old_seed = bytes(range(32))
    new_seed = bytes(reversed(range(32)))
    registry = StaticProducerKeyRegistry({
        ("tenant-a", "producer-a", "old-key"): record(key_id="old-key", seed=old_seed),
        ("tenant-a", "producer-a", "new-key"): record(key_id="new-key", seed=new_seed),
    })
    for key_id, expected in (("old-key", public(old_seed)), ("new-key", public(new_seed))):
        assert registry.resolve(
            tenant_id="tenant-a", producer_id="producer-a",
            key_id=key_id, at_time="2026-12-25T00:00:00Z",
        ) == expected


@pytest.mark.parametrize(
    "kwargs",
    [
        {"public_key": b"short"},
        {"not_before": "not-a-time"},
        {"not_before": "2026-01-01T00:00:00Z", "not_after": "2025-01-01T00:00:00Z"},
        {"not_before": "2026-01-01T00:00:00Z", "revoked_at": "2025-12-31T00:00:00Z"},
    ],
)
def test_malformed_key_records_are_rejected(kwargs):
    values = {
        "tenant_id": "tenant-a",
        "producer_id": "producer-a",
        "key_id": "key-1",
        "public_key": public(bytes(range(32))),
        "not_before": "2026-01-01T00:00:00Z",
    }
    values.update(kwargs)
    with pytest.raises(ValueError):
        ProducerKeyRecord(**values)


def test_registry_rejects_key_tuple_that_does_not_match_record():
    with pytest.raises(ValueError, match="must match"):
        StaticProducerKeyRegistry({
            ("tenant-b", "producer-a", "key-1"): record()
        })



def test_registry_snapshot_cannot_be_mutated_after_construction():
    source = {("tenant-a", "producer-a", "key-1"): record()}
    registry = StaticProducerKeyRegistry(source)
    source.clear()
    assert registry.resolve(
        tenant_id="tenant-a", producer_id="producer-a",
        key_id="key-1", at_time="2026-12-25T00:00:00Z",
    ) == public(bytes(range(32)))
    with pytest.raises(TypeError):
        registry._records[("tenant-b", "producer-a", "key-1")] = record(tenant="tenant-b")
