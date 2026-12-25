from __future__ import annotations

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from kee.anchor_signer import CallbackAnchorSigner


def test_callback_signer_passes_exact_digest_to_external_provider():
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex("33" * 32))
    seen = []
    signer = CallbackAnchorSigner(
        key_id="kms-ed25519-version-7",
        sign_digest_callback=lambda digest: seen.append(digest) or key.sign(digest),
    )
    digest = bytes.fromhex("ab" * 32)
    signature = signer.sign_digest(digest)
    assert signer.key_id == "kms-ed25519-version-7"
    assert seen == [digest]
    assert len(signature) == 64
    key.public_key().verify(signature, digest)


def test_callback_signer_rejects_invalid_digest_and_signature():
    signer = CallbackAnchorSigner(
        key_id="kms-key-1",
        sign_digest_callback=lambda _digest: b"short",
    )
    with pytest.raises(ValueError, match="32 bytes"):
        signer.sign_digest(b"short")
    with pytest.raises(ValueError, match="64-byte"):
        signer.sign_digest(b"\x01" * 32)


def test_callback_signer_propagates_provider_failure():
    def unavailable(_digest: bytes) -> bytes:
        raise RuntimeError("KMS unavailable")

    signer = CallbackAnchorSigner(
        key_id="kms-key-1",
        sign_digest_callback=unavailable,
    )
    with pytest.raises(RuntimeError, match="KMS unavailable"):
        signer.sign_digest(b"\x01" * 32)


def test_callback_signer_requires_callable_and_key_id():
    with pytest.raises(ValueError, match="key_id"):
        CallbackAnchorSigner(key_id=" ", sign_digest_callback=lambda digest: digest)
    with pytest.raises(ValueError, match="callable"):
        CallbackAnchorSigner(key_id="kms-key-1", sign_digest_callback=None)
