import pytest

from kee.anchor_protocol import (
    AnchorProtocolError,
    AnchorSignatureError,
    PROTOCOL,
    canonical_json,
    checkpoint_digest,
    sign_checkpoint,
    strict_json_loads,
    validate_checkpoint_envelope,
    verify_checkpoint_signature,
)


def envelope(**overrides):
    value = {
        "protocol": PROTOCOL,
        "tenant_id": "tenant-a",
        "stream_id": "audit-main",
        "sequence": 1,
        "previous_checkpoint_sha256": None,
        "local_head_sha256": "a" * 64,
        "event_count": 1,
        "digest_version": 1,
        "schema_version": 1,
        "created_at": "2026-12-25T12:00:00Z",
        "producer_id": "kee-host",
        "key_id": "test-key-1",
        "signature_algorithm": "Ed25519",
    }
    value.update(overrides)
    return value


def test_canonical_json_is_order_independent_and_compact():
    assert canonical_json({"z": 2, "a": 1}) == b'{"a":1,"z":2}'


@pytest.mark.parametrize("raw", [
    '{"a":1,"a":2}',
    '{"nested":{"x":1,"x":2}}',
    '{"x":NaN}',
    '{"x":Infinity}',
    '{"x":-Infinity}',
])
def test_strict_json_rejects_ambiguous_or_nonfinite_json(raw):
    with pytest.raises(AnchorProtocolError):
        strict_json_loads(raw)


def test_strict_json_rejects_invalid_utf8_and_malformed_json():
    with pytest.raises(AnchorProtocolError, match="UTF-8"):
        strict_json_loads(b"\xff")
    with pytest.raises(AnchorProtocolError, match="malformed"):
        strict_json_loads('{"x":')


def test_envelope_validates_and_digest_is_deterministic():
    item = envelope()
    assert validate_checkpoint_envelope(item) == item
    assert checkpoint_digest(item) == checkpoint_digest(dict(reversed(list(item.items()))))


def test_checkpoint_digest_matches_frozen_protocol_vector():
    assert checkpoint_digest(envelope()) == (
        "bb70289ac81eb40ed202bc077a3202cf1e40248aac46ec4a59b929c383021268"
    )


@pytest.mark.parametrize("changes, message", [
    ({"sequence": True}, "positive integer"),
    ({"event_count": 0}, "positive integer"),
    ({"sequence": 2}, "previous_checkpoint"),
    ({"local_head_sha256": "A" * 64}, "lowercase"),
    ({"tenant_id": " "}, "non-empty"),
    ({"created_at": "2026-12-25T12:00:00+00:00"}, "Z suffix"),
    ({"signature_algorithm": "unknown"}, "unsupported"),
    ({"unexpected": "field"}, "fields mismatch"),
])
def test_invalid_envelope_is_rejected(changes, message):
    with pytest.raises(AnchorProtocolError, match=message):
        validate_checkpoint_envelope(envelope(**changes))


def test_successor_requires_valid_predecessor():
    item = envelope(sequence=2, previous_checkpoint_sha256="b" * 64)
    assert checkpoint_digest(item)
    with pytest.raises(AnchorProtocolError, match="predecessor"):
        validate_checkpoint_envelope(envelope(
            sequence=1, previous_checkpoint_sha256="b" * 64
        ))


def test_invalid_unicode_is_rejected():
    with pytest.raises(AnchorProtocolError, match="canonical UTF-8"):
        canonical_json({"bad": chr(0xD800)})


def test_ed25519_sign_and_verify_and_tamper_detection():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    seed = bytes(range(32))
    private = Ed25519PrivateKey.from_private_bytes(seed)
    public = private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    item = envelope()
    signature = sign_checkpoint(item, seed)
    assert verify_checkpoint_signature(item, signature, public)
    with pytest.raises(AnchorSignatureError):
        verify_checkpoint_signature(
            envelope(local_head_sha256="c" * 64), signature, public
        )
