import pytest

from kee.task_integrity import task_legacy_transcript_sha256


TASK_ID = "legacy-task"
TASK_DIGEST = "a" * 64


def event(event_id=3, payload_json='{"task_sha256":"legacy"}'):
    return {
        "event_id": event_id,
        "task_id": TASK_ID,
        "from_state": None,
        "to_state": "proposed",
        "event_type": "submitted",
        "actor": "user",
        "occurred_at": "2026-12-25T00:00:00Z",
        "payload_json": payload_json,
        "event_sha256": "b" * 64,
    }


def test_legacy_transcript_commitment_is_deterministic():
    rows = [event(), {**event(8, '{"note":"second"}'), "from_state": "proposed",
                      "to_state": "approved", "event_type": "approved"}]
    first = task_legacy_transcript_sha256(TASK_ID, TASK_DIGEST, rows)
    second = task_legacy_transcript_sha256(TASK_ID, TASK_DIGEST, rows)
    assert first == second
    assert len(first) == 64


def test_legacy_transcript_commitment_preserves_original_payload_text():
    original = task_legacy_transcript_sha256(TASK_ID, TASK_DIGEST, [event(payload_json='{"a":1,"b":2}')])
    whitespace_changed = task_legacy_transcript_sha256(
        TASK_ID, TASK_DIGEST, [event(payload_json='{ "a": 1, "b": 2 }')]
    )
    assert original != whitespace_changed


def test_legacy_transcript_commitment_rejects_reordered_or_duplicate_event_ids():
    with pytest.raises(ValueError, match="strictly increasing"):
        task_legacy_transcript_sha256(TASK_ID, TASK_DIGEST, [event(8), event(3)])
    with pytest.raises(ValueError, match="strictly increasing"):
        task_legacy_transcript_sha256(TASK_ID, TASK_DIGEST, [event(3), event(3)])


def test_legacy_transcript_commitment_rejects_cross_task_or_malformed_digest():
    with pytest.raises(ValueError, match="task_id mismatch"):
        task_legacy_transcript_sha256(TASK_ID, TASK_DIGEST, [{**event(), "task_id": "other"}])
    with pytest.raises(ValueError, match="lowercase SHA-256"):
        task_legacy_transcript_sha256(TASK_ID, "not-a-digest", [event()])


def test_legacy_transcript_commitment_rejects_empty_transcript():
    with pytest.raises(ValueError, match="at least one event"):
        task_legacy_transcript_sha256(TASK_ID, TASK_DIGEST, [])
