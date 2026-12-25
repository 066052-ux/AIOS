"""Receipt-signing interfaces for M052 anchor services.

Production deployments should implement AnchorSigner with a KMS/HSM-backed
provider. Ed25519SeedSigner is a local development/test adapter only; it keeps
the supplied seed in process memory and does not provide hardware key custody.
"""
from __future__ import annotations

from typing import Protocol, runtime_checkable


@runtime_checkable
class AnchorSigner(Protocol):
    """Minimal signer contract; private key material never enters the store API."""

    @property
    def key_id(self) -> str:
        """Stable public key version identifier embedded in signed receipts."""

    def sign_digest(self, digest: bytes) -> bytes:
        """Sign exactly one 32-byte protocol digest and return a 64-byte signature."""


class Ed25519SeedSigner:
    """Local-only Ed25519 signer backed by an explicitly supplied 32-byte seed."""

    __slots__ = ("_key_id", "_private_key")

    def __init__(self, *, key_id: str, private_key: bytes) -> None:
        if not isinstance(key_id, str) or not key_id.strip():
            raise ValueError("key_id is required")
        if not isinstance(private_key, bytes) or len(private_key) != 32:
            raise ValueError("private_key must be a 32-byte Ed25519 seed")
        self._key_id = key_id
        self._private_key = bytes(private_key)

    @property
    def key_id(self) -> str:
        return self._key_id

    def sign_digest(self, digest: bytes) -> bytes:
        if not isinstance(digest, bytes) or len(digest) != 32:
            raise ValueError("digest must be exactly 32 bytes")
        try:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        except ImportError as exc:
            raise RuntimeError("Ed25519 support requires the 'cryptography' package") from exc
        return Ed25519PrivateKey.from_private_bytes(self._private_key).sign(digest)


__all__ = ["AnchorSigner", "Ed25519SeedSigner"]
