"""Out-of-band transparency-log signing-key lifecycle policy.

The static registry is an immutable verifier configuration snapshot. It does
not fetch keys from receipts or authenticate its own updates.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Protocol, Sequence


class TransparencyLogKeyError(ValueError):
    """A transparency-log key is unknown, invalid, expired, or revoked."""


def _identifier(value: object, field: str) -> str:
    if (not isinstance(value, str) or not value.strip() or len(value) > 256
            or any(ord(c) < 32 or ord(c) == 127 for c in value)):
        raise TransparencyLogKeyError(f"{field} must be a valid identifier")
    value.encode("utf-8", errors="strict")
    return value


def _parse_utc(value: object, field: str) -> datetime:
    if not isinstance(value, str) or not value.endswith("Z"):
        raise TransparencyLogKeyError(f"{field} must be an ISO-8601 UTC timestamp")
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as exc:
        raise TransparencyLogKeyError(f"{field} must be a valid ISO-8601 timestamp") from exc
    if parsed.tzinfo is None or parsed.utcoffset() != timezone.utc.utcoffset(parsed):
        raise TransparencyLogKeyError(f"{field} must be UTC")
    return parsed


@dataclass(frozen=True, slots=True)
class TransparencyLogKeyRecord:
    log_id: str
    key_id: str
    public_key: bytes
    not_before: str
    not_after: str | None = None
    revoked_at: str | None = None


class TransparencyLogKeyRegistry(Protocol):
    def resolve(self, *, log_id: str, key_id: str, issued_at: str) -> bytes: ...


@dataclass(frozen=True, slots=True)
class StaticTransparencyLogKeyRegistry:
    """Immutable pinned key set supplied by an out-of-band trust policy."""
    records: Sequence[TransparencyLogKeyRecord]

    def __post_init__(self) -> None:
        records = tuple(self.records)
        object.__setattr__(self, "records", records)
        seen_ids: set[tuple[str, str]] = set()
        seen_keys: set[tuple[str, bytes]] = set()
        for record in self.records:
            if not isinstance(record, TransparencyLogKeyRecord):
                raise TransparencyLogKeyError("registry records must be key records")
            log_id = _identifier(record.log_id, "log_id")
            key_id = _identifier(record.key_id, "key_id")
            if not isinstance(record.public_key, bytes) or len(record.public_key) != 32:
                raise TransparencyLogKeyError("Ed25519 public keys must be 32 bytes")
            identity = (log_id, key_id)
            if identity in seen_ids:
                raise TransparencyLogKeyError("duplicate log/key identity in registry")
            material = (log_id, record.public_key)
            if material in seen_keys:
                raise TransparencyLogKeyError("public key material reused across key versions")
            seen_ids.add(identity)
            seen_keys.add(material)
            start = _parse_utc(record.not_before, "not_before")
            end = _parse_utc(record.not_after, "not_after") if record.not_after is not None else None
            revoked = _parse_utc(record.revoked_at, "revoked_at") if record.revoked_at is not None else None
            if end is not None and end < start:
                raise TransparencyLogKeyError("not_after precedes not_before")
            if revoked is not None and revoked < start:
                raise TransparencyLogKeyError("revoked_at precedes not_before")

    def resolve(self, *, log_id: str, key_id: str, issued_at: str) -> bytes:
        log_id = _identifier(log_id, "log_id")
        key_id = _identifier(key_id, "key_id")
        issued = _parse_utc(issued_at, "issued_at")
        matches = [
            record for record in self.records
            if record.log_id == log_id and record.key_id == key_id
        ]
        if not matches:
            raise TransparencyLogKeyError("transparency log key is not pinned")
        record = matches[0]
        if record.revoked_at is not None:
            raise TransparencyLogKeyError("transparency log key is revoked")
        not_before = _parse_utc(record.not_before, "not_before")
        if issued < not_before:
            raise TransparencyLogKeyError("receipt predates transparency log key validity")
        if record.not_after is not None and issued > _parse_utc(record.not_after, "not_after"):
            raise TransparencyLogKeyError("transparency log key is expired")
        return record.public_key


__all__ = [
    "TransparencyLogKeyError", "TransparencyLogKeyRecord",
    "TransparencyLogKeyRegistry", "StaticTransparencyLogKeyRegistry",
]
