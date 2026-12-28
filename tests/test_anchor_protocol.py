import pytest

from kee.anchor_protocol import (
    AnchorProtocolError,
    AnchorSignatureError,
    PROTOCOL,
    canonical_json,
    checkpoint_digest,
    receipt_digest,
    sign_checkpoint,
    sign_receipt,
    strict_json_loads,
    validate_anchor_receipt,
    validate_checkpoint_envelope,
    verify_checkpoint_signature,
    verify_receipt_signature,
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


def receipt(**overrides):
    value = {
        "protocol": PROTOCOL,
        "tenant_id": "tenant-a",
        "stream_id": "audit-main",
        "sequence": 1,
        "previous_checkpoint_sha256": None,
        "checkpoint_sha256": "bb70289ac81eb40ed202bc077a3202cf1e40248aac46ec4a59b929c383021268",
        "local_head_sha256": "a" * 64,
        "event_count": 1,
        "receipt_id": "receipt-0001",
        "anchor_key_id": "anchor-test-key-1",
        "signature_algorithm": "Ed25519",
        "anchored_at": "2026-12-25T12:00:01Z",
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


def test_receipt_validation_binds_every_checkpoint_field():
    item = envelope()
    accepted = receipt()
    assert validate_anchor_receipt(accepted, item) == accepted
    for field, changed in (
        ("tenant_id", "tenant-b"),
        ("stream_id", "other-stream"),
        ("sequence", 2),
        ("checkpoint_sha256", "c" * 64),
        ("local_head_sha256", "d" * 64),
        ("event_count", 2),
        ("previous_checkpoint_sha256", "e" * 64),
    ):
        with pytest.raises(AnchorProtocolError, match="binding mismatch"):
            validate_anchor_receipt({**accepted, field: changed}, item)


def test_receipt_rejects_extra_fields_and_invalid_timestamp():
    with pytest.raises(AnchorProtocolError, match="fields mismatch"):
        validate_anchor_receipt({**receipt(), "extra": "no"}, envelope())
    with pytest.raises(AnchorProtocolError, match="Z suffix"):
        validate_anchor_receipt(
            {**receipt(), "anchored_at": "2026-12-25T12:00:01+00:00"},
            envelope(),
        )


def test_receipt_digest_matches_independent_frozen_vector():
    assert receipt_digest(receipt()) == (
        "15d0414202c6827d4c6b1140a931a837cf8b9db0c959231e49051154f280624d"
    )


def test_receipt_ed25519_signature_matches_frozen_vector_and_verifies():
    seed = bytes(range(32))
    signature = sign_receipt(receipt(), seed)
    assert signature.hex() == (
        "93019afceb50c7445d027a034565410745e030b729623c6f76527fb4fc4e6ea8"
        "e99da8c461a8345784bf9f541f15a21c3f658d169ced96778baaf51ae9fd350f"
    )
    public = bytes.fromhex(
        "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8"
    )
    assert verify_receipt_signature(receipt(), envelope(), signature, public)
    with pytest.raises(AnchorSignatureError):
        verify_receipt_signature(
            {**receipt(), "receipt_id": "substituted"},
            envelope(), signature, public,
        )


@pytest.mark.parametrize(
    "changes",
    [
        {"sequence": 2, "previous_checkpoint_sha256": None},
        {"sequence": 1, "previous_checkpoint_sha256": "b" * 64},
    ],
)
def test_receipt_digest_rejects_inconsistent_genesis_predecessor(changes):
    with pytest.raises(AnchorProtocolError, match="predecessor"):
        receipt_digest(receipt(**changes))


def test_receipt_signature_rejects_changed_signed_timestamp():
    seed = bytes(range(32))
    signature = sign_receipt(receipt(), seed)
    public = bytes.fromhex(
        "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8"
    )
    altered = {**receipt(), "anchored_at": "2026-12-25T12:00:02Z"}
    with pytest.raises(AnchorSignatureError):
        verify_receipt_signature(altered, envelope(), signature, public)


def test_checkpoint_signature_rejects_wrong_public_key():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization

    seed = bytes(range(32))
    signature = sign_checkpoint(envelope(), seed)
    wrong_public = Ed25519PrivateKey.from_private_bytes(bytes(reversed(range(32)))).public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    with pytest.raises(AnchorSignatureError):
        verify_checkpoint_signature(envelope(), signature, wrong_public)


def test_checkpoint_and_receipt_validators_reject_non_mapping_inputs():
    with pytest.raises(AnchorProtocolError, match="must be an object"):
        validate_checkpoint_envelope([])
    with pytest.raises(AnchorProtocolError, match="must be an object"):
        validate_anchor_receipt([], envelope())
