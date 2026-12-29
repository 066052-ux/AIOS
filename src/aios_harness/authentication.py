"""Authentication preparation contracts for the recovery persistence boundary.

Remote signing is deliberately represented separately from local verification.
The SQLite transaction layer must consume only already-prepared artifacts and
must never call a remote signer or a remote-capable key resolver.
"""
from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from typing import Mapping, Protocol


class RemotePreparedCallSigner(Protocol):
    """Host-managed signer; implementations may perform network/KMS operations."""

    def sign(self, key_id: str, canonical_payload: bytes) -> bytes: ...


class LocalPreparedCallVerifier(Protocol):
    """Deterministic verifier backed only by locally available public material."""

    @property
    def key_id(self) -> str: ...

    def verify(self, canonical_payload: bytes, authenticator: bytes) -> bool: ...


class LocalPreparedCallVerifierResolver(Protocol):
    """Resolve a verifier without network access or other external side effects."""

    def resolve_local(self, key_id: str) -> LocalPreparedCallVerifier: ...


@dataclass(frozen=True, slots=True)
class PreparedAuthenticationArtifact:
    """One immutable canonical payload and its precomputed authenticator."""

    purpose: str
    key_id: str
    canonical_payload: bytes
    authenticator: bytes

    def __post_init__(self) -> None:
        if not isinstance(self.purpose, str) or not self.purpose.strip():
            raise ValueError("artifact purpose must be a non-empty string")
        if not isinstance(self.key_id, str) or not self.key_id.strip():
            raise ValueError("artifact key_id must be a non-empty string")
        if not isinstance(self.canonical_payload, bytes) or not self.canonical_payload:
            raise ValueError("artifact canonical_payload must be non-empty bytes")
        if not isinstance(self.authenticator, bytes) or not self.authenticator:
            raise ValueError("artifact authenticator must be non-empty bytes")


@dataclass(frozen=True, slots=True)
class PreparedAuthenticationBundle:
    """Complete authentication material prepared before the SQLite write txn.

    The bundle records the snapshot/CAS identity and the durable event-ID
    reservation used to construct all event-derived authentication artifacts.
    It does not itself authorize a commit: the transaction must re-read state,
    check these expectations, and verify every artifact with a local verifier.
    """

    record_id: str
    expected_version: int | None
    reserved_event_id: int
    key_id: str
    artifacts: tuple[PreparedAuthenticationArtifact, ...]

    def __post_init__(self) -> None:
        if not isinstance(self.record_id, str) or not self.record_id.strip():
            raise ValueError("bundle record_id must be a non-empty string")
        if self.expected_version is not None and (
            isinstance(self.expected_version, bool)
            or not isinstance(self.expected_version, int)
            or self.expected_version < 1
        ):
            raise ValueError("bundle expected_version must be a positive integer or None")
        if (
            isinstance(self.reserved_event_id, bool)
            or not isinstance(self.reserved_event_id, int)
            or self.reserved_event_id < 1
        ):
            raise ValueError("bundle reserved_event_id must be a positive integer")
        if not isinstance(self.key_id, str) or not self.key_id.strip():
            raise ValueError("bundle key_id must be a non-empty string")
        if not isinstance(self.artifacts, tuple) or not self.artifacts:
            raise ValueError("bundle artifacts must be a non-empty tuple")
        purposes: set[str] = set()
        for artifact in self.artifacts:
            if not isinstance(artifact, PreparedAuthenticationArtifact):
                raise ValueError("bundle artifacts must be PreparedAuthenticationArtifact values")
            if artifact.key_id != self.key_id:
                raise ValueError("all bundle artifacts must use the bundle key_id")
            if artifact.purpose in purposes:
                raise ValueError("bundle artifact purposes must be unique")
            purposes.add(artifact.purpose)

class StaticLocalPreparedCallVerifierResolver:
    """Immutable in-process registry; never performs network or KMS lookups."""

    def __init__(self, verifiers: Mapping[str, LocalPreparedCallVerifier]) -> None:
        if not isinstance(verifiers, Mapping) or not verifiers:
            raise ValueError("local verifier registry must be a non-empty mapping")
        resolved: dict[str, LocalPreparedCallVerifier] = {}
        for key_id, verifier in verifiers.items():
            if (
                not isinstance(key_id, str) or not key_id.strip()
                or getattr(verifier, "key_id", None) != key_id
                or not callable(getattr(verifier, "verify", None))
            ):
                raise ValueError("local verifier registry entries must match exact key identities")
            resolved[key_id] = verifier
        self._verifiers = MappingProxyType(resolved)

    def resolve_local(self, key_id: str) -> LocalPreparedCallVerifier:
        if not isinstance(key_id, str) or not key_id.strip():
            raise KeyError("local verifier key ID is invalid")
        verifier = self._verifiers.get(key_id)
        if verifier is None:
            raise KeyError(f"local verifier key is unavailable: {key_id}")
        if verifier.key_id != key_id:
            raise KeyError("local verifier key identity mismatch")
        return verifier

def prepare_authentication_bundle(
    *,
    record_id: str,
    expected_version: int | None,
    reserved_event_id: int,
    key_id: str,
    signer: RemotePreparedCallSigner,
    payloads: tuple[tuple[str, bytes], ...],
) -> PreparedAuthenticationBundle:
    """Sign a complete artifact set before entering a persistence transaction.

    The caller is responsible for invoking this function outside any SQLite
    transaction or write lock. Payload order is preserved and purposes must be
    unique. A signing failure aborts preparation; no partial bundle is returned.
    """
    if not callable(getattr(signer, "sign", None)):
        raise TypeError("signer must implement sign(key_id, canonical_payload)")
    if not isinstance(payloads, tuple) or not payloads:
        raise ValueError("payloads must be a non-empty tuple")
    artifacts: list[PreparedAuthenticationArtifact] = []
    seen: set[str] = set()
    for item in payloads:
        if not isinstance(item, tuple) or len(item) != 2:
            raise ValueError("each payload entry must be a (purpose, canonical_payload) tuple")
        purpose, canonical_payload = item
        if not isinstance(purpose, str) or not purpose.strip() or purpose in seen:
            raise ValueError("payload purposes must be non-empty and unique")
        if not isinstance(canonical_payload, bytes) or not canonical_payload:
            raise ValueError("canonical payloads must be non-empty bytes")
        authenticator = signer.sign(key_id, canonical_payload)
        if not isinstance(authenticator, bytes) or not authenticator:
            raise ValueError(f"signer returned an invalid authenticator for {purpose}")
        artifacts.append(PreparedAuthenticationArtifact(
            purpose=purpose,
            key_id=key_id,
            canonical_payload=canonical_payload,
            authenticator=authenticator,
        ))
        seen.add(purpose)
    return PreparedAuthenticationBundle(
        record_id=record_id,
        expected_version=expected_version,
        reserved_event_id=reserved_event_id,
        key_id=key_id,
        artifacts=tuple(artifacts),
    )
