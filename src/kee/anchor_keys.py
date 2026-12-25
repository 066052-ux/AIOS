"""Tenant-scoped producer key registry for M052.

The registry is deliberately injected into the anchor service. Production
deployments should back this interface with an independently administered
identity/key system; this in-memory implementation is deterministic and useful
for local integration tests.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from types import MappingProxyType
from typing import Protocol
import re

_TIMESTAMP = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z\Z")


class ProducerKeyRegistryError(ValueError):
    """A producer key is unknown, out of validity, or revoked."""


class ProducerKeyResolver(Protocol):
    """Tenant-scoped public-key resolver consumed by anchor services."""

    def resolve(
        self, *, tenant_id: str, producer_id: str, key_id: str, at_time: str
    ) -> bytes:
        """Return an authorized 32-byte public key or raise on any failure."""


def _parse_utc(value: str, field: str) -> datetime:
    if not isinstance(value, str) or _TIMESTAMP.fullmatch(value) is None:
        raise ValueError(f"{field} must be an RFC 3339 UTC timestamp ending in Z")
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as exc:
        raise ValueError(f"{field} is not a valid timestamp") from exc
    return parsed.astimezone(timezone.utc)


@dataclass(frozen=True, slots=True)
class ProducerKeyRecord:
    tenant_id: str
    producer_id: str
    key_id: str
    public_key: bytes
    not_before: str
    not_after: str | None = None
    revoked_at: str | None = None

    def __post_init__(self) -> None:
        for field, value in (
            ("tenant_id", self.tenant_id),
            ("producer_id", self.producer_id),
            ("key_id", self.key_id),
        ):
            if not isinstance(value, str) or not value.strip() or len(value) > 256:
                raise ValueError(f"{field} must be a non-empty string of at most 256 characters")
            if any(ord(char) < 32 or ord(char) == 127 for char in value):
                raise ValueError(f"{field} contains control characters")
        if not isinstance(self.public_key, bytes) or len(self.public_key) != 32:
            raise ValueError("public_key must be a 32-byte Ed25519 public key")
        start = _parse_utc(self.not_before, "not_before")
        end = _parse_utc(self.not_after, "not_after") if self.not_after else None
        revoked = _parse_utc(self.revoked_at, "revoked_at") if self.revoked_at else None
        if end is not None and end <= start:
            raise ValueError("not_after must be later than not_before")
        if revoked is not None and revoked < start:
            raise ValueError("revoked_at cannot precede not_before")


class StaticProducerKeyRegistry:
    """Immutable snapshot supporting overlapping keys during rotation."""

    def __init__(self, records: Mapping[tuple[str, str, str], ProducerKeyRecord]):
        copied = dict(records)
        for key, record in copied.items():
            if (
                not isinstance(key, tuple)
                or len(key) != 3
                or not isinstance(record, ProducerKeyRecord)
                or key != (record.tenant_id, record.producer_id, record.key_id)
            ):
                raise ValueError("registry keys must match (tenant_id, producer_id, key_id)")
        self._records = MappingProxyType(copied)

    def resolve(
        self,
        *,
        tenant_id: str,
        producer_id: str,
        key_id: str,
        at_time: str,
    ) -> bytes:
        record = self._records.get((tenant_id, producer_id, key_id))
        if record is None:
            raise ProducerKeyRegistryError("producer key is not registered for this tenant and producer")
        instant = _parse_utc(at_time, "at_time")
        if instant < _parse_utc(record.not_before, "not_before"):
            raise ProducerKeyRegistryError("producer key is not yet valid")
        if record.not_after and instant >= _parse_utc(record.not_after, "not_after"):
            raise ProducerKeyRegistryError("producer key validity period has ended")
        if record.revoked_at and instant >= _parse_utc(record.revoked_at, "revoked_at"):
            raise ProducerKeyRegistryError("producer key has been revoked")
        return record.public_key


__all__ = [
    "ProducerKeyRegistryError",
    "ProducerKeyRecord",
    "ProducerKeyResolver",
    "StaticProducerKeyRegistry",
]
