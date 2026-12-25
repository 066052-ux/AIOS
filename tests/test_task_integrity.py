import pytest

from kee.task_integrity import (
    StrictJSONError,
    canonical_json,
    strict_json_loads,
    task_event_genesis_sha256,
    task_event_v2_sha256,
    task_payload_sha256,
    task_payload_sha256_from_json,
)


def test_strict_json_rejects_duplicate_keys_at_nested_levels():
    with pytest.raises(StrictJSONError, match="duplicate"):
        strict_json_loads('{"task":{"x":1,"x":2}}')


@pytest.mark.parametrize("raw", ['{"x":NaN}', '{"x":Infinity}', '{"x":-Infinity}'])
def test_strict_json_rejects_non_finite_constants(raw):
    with pytest.raises(StrictJSONError, match="non-finite"):
        strict_json_loads(raw)


def test_strict_json_rejects_invalid_utf8_and_malformed_json():
    with pytest.raises(StrictJSONError, match="UTF-8"):
        strict_json_loads(b"\xff")
    with pytest.raises(StrictJSONError, match="malformed"):
        strict_json_loads('{"x":')


def test_canonical_json_is_stable_and_rejects_nan():
    assert canonical_json({"b": 2, "a": 1}) == b'{"a":1,"b":2}'
    with pytest.raises(StrictJSONError):
        canonical_json({"x": float("nan")})


def test_task_fingerprint_uses_canonical_parsed_payload():
    left = task_payload_sha256({"task_id": "t1", "value": 3})
    right = task_payload_sha256_from_json(b'{ "value": 3, "task_id": "t1" }')
    assert left == right


def test_task_payload_fingerprint_requires_object():
    with pytest.raises(StrictJSONError, match="object"):
        task_payload_sha256_from_json('["not", "an", "object"]')


def test_genesis_is_task_bound_and_deterministic():
    assert task_event_genesis_sha256("t1") == task_event_genesis_sha256("t1")
    assert task_event_genesis_sha256("t1") != task_event_genesis_sha256("t2")
    with pytest.raises(ValueError):
        task_event_genesis_sha256("")


def event():
    return {
        "digest_version": 2,
        "task_id": "t1",
        "task_sequence": 1,
        "previous_event_sha256": task_event_genesis_sha256("t1"),
        "from_state": None,
        "to_state": "proposed",
        "event_type": "migration_boundary",
        "actor": "migration",
        "occurred_at": "2026-12-25T00:00:00Z",
        "payload": {"task_sha256": "a" * 64},
    }


def test_v2_event_digest_is_deterministic_and_binds_linkage():
    item = event()
    digest = task_event_v2_sha256(item)
    assert digest == task_event_v2_sha256(dict(item))
    changed = dict(item, previous_event_sha256="b" * 64)
    assert digest != task_event_v2_sha256(changed)


def test_v2_event_digest_rejects_invalid_sequence_and_missing_linkage():
    item = event()
    with pytest.raises(ValueError, match="positive integer"):
        task_event_v2_sha256(dict(item, task_sequence=True))
    missing = dict(item)
    del missing["previous_event_sha256"]
    with pytest.raises(ValueError, match="missing"):
        task_event_v2_sha256(missing)


def test_v2_event_digest_rejects_non_hex_previous_digest():
    with pytest.raises(ValueError, match="lowercase"):
        task_event_v2_sha256(dict(event(), previous_event_sha256="z" * 64))



@pytest.mark.parametrize("previous", [" " * 64, "A" * 64, "g" * 64, "a" * 63])
def test_v2_event_digest_rejects_noncanonical_previous_digest(previous):
    with pytest.raises(ValueError, match="lowercase"):
        task_event_v2_sha256(dict(event(), previous_event_sha256=previous))


def test_canonical_json_rejects_unpaired_surrogate():
    with pytest.raises(StrictJSONError, match="Unicode"):
        canonical_json({"value": chr(0xD800)})


def test_genesis_rejects_unpaired_surrogate_task_id():
    with pytest.raises(ValueError, match="Unicode"):
        task_event_genesis_sha256(chr(0xD800))
