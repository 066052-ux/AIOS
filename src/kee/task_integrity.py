"""Strict canonical JSON and versioned task-event digest primitives (M051 groundwork).

These helpers are deliberately not wired into TaskLifecycleStore yet. Runtime
migration and verification must land only with their complete compatibility
and adversarial test suite.
"""
from __future__ import annotations

from hashlib import sha256
import json
import re
from typing import Any

_TASK_DOMAIN = b"KEE:TASK_PAYLOAD:V1\0"
_EVENT_DOMAIN = b"KEE:TASK_EVENT:V2\0"
_GENESIS_DOMAIN = b"KEE:TASK_EVENT:V2:GENESIS\0"


class StrictJSONError(ValueError):
    """Raised when JSON is ambiguous or outside the canonical data contract."""


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise StrictJSONError(f"duplicate JSON object key: {key}")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise StrictJSONError(f"non-finite JSON number is not allowed: {value}")


def strict_json_loads(value: str | bytes) -> Any:
    """Parse JSON while rejecting duplicate keys and NaN/Infinity constants."""
    if isinstance(value, bytes):
        try:
            value = value.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise StrictJSONError("JSON input must be valid UTF-8") from exc
    if not isinstance(value, str):
        raise TypeError("JSON input must be str or bytes")
    try:
        return json.loads(
            value,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_constant,
        )
    except StrictJSONError:
        raise
    except (json.JSONDecodeError, RecursionError) as exc:
        raise StrictJSONError("malformed or excessively nested JSON") from exc


def canonical_json(value: Any) -> bytes:
    """Return the single UTF-8 canonical encoding used by M051 fingerprints."""
    try:
        encoded = json.dumps(
            value,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        )
    except (TypeError, ValueError, RecursionError) as exc:
        raise StrictJSONError("value cannot be represented as canonical JSON") from exc
    try:
        return encoded.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise StrictJSONError("value contains invalid Unicode surrogate data") from exc


def task_payload_sha256(task: dict[str, Any]) -> str:
    """Fingerprint a task object using the domain-separated canonical format."""
    if not isinstance(task, dict):
        raise TypeError("task payload must be an object")
    return sha256(_TASK_DOMAIN + canonical_json(task)).hexdigest()


def task_payload_sha256_from_json(raw: str | bytes) -> str:
    """Strictly parse stored JSON, then fingerprint its canonical object."""
    task = strict_json_loads(raw)
    if not isinstance(task, dict):
        raise StrictJSONError("task payload must decode to a JSON object")
    return task_payload_sha256(task)


def task_event_genesis_sha256(task_id: str) -> str:
    """Return a task-bound v2 genesis digest; this is not an external anchor."""
    if not isinstance(task_id, str) or not task_id:
        raise ValueError("task_id must be a non-empty string")
    try:
        task_id_bytes = task_id.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise ValueError("task_id must contain valid Unicode scalar values") from exc
    return sha256(_GENESIS_DOMAIN + task_id_bytes).hexdigest()


def task_event_v2_sha256(event: dict[str, Any]) -> str:
    """Digest a v2 event using an explicit domain and required linkage fields."""
    if not isinstance(event, dict):
        raise TypeError("event must be an object")
    required = {
        "digest_version",
        "task_id",
        "task_sequence",
        "previous_event_sha256",
        "from_state",
        "to_state",
        "event_type",
        "actor",
        "occurred_at",
        "payload",
    }
    missing = required.difference(event)
    if missing:
        raise ValueError(f"missing v2 event fields: {', '.join(sorted(missing))}")
    if event["digest_version"] != 2:
        raise ValueError("digest_version must be 2")
    if not isinstance(event["task_id"], str) or not event["task_id"]:
        raise ValueError("task_id must be a non-empty string")
    if isinstance(event["task_sequence"], bool) or not isinstance(event["task_sequence"], int) or event["task_sequence"] < 1:
        raise ValueError("task_sequence must be a positive integer")
    previous = event["previous_event_sha256"]
    if not isinstance(previous, str) or re.fullmatch(r"[0-9a-f]{64}", previous) is None:
        raise ValueError("previous_event_sha256 must be exactly 64 lowercase SHA-256 hex characters")
    if not isinstance(event["payload"], dict):
        raise ValueError("event payload must be an object")
    return sha256(_EVENT_DOMAIN + canonical_json(event)).hexdigest()


_LEGACY_TRANSCRIPT_DOMAIN = b"KEE:TASK_LEGACY_TRANSCRIPT:V1\\0"


def task_legacy_transcript_sha256(
    task_id: str,
    legacy_task_sha256: str,
    events: list[dict[str, Any]],
) -> str:
    """Commit to an ordered, byte-preserving representation of a legacy V1 transcript.

    payload_json is deliberately committed as its original stored string; it is
    not parsed and re-serialized. This commitment identifies the exact legacy
    rows presented at migration time, but is not proof they were authentic
    before that time and is not an external trust anchor.
    """
    if not isinstance(task_id, str) or not task_id:
        raise ValueError("task_id must be a non-empty string")
    if not isinstance(legacy_task_sha256, str) or re.fullmatch(r"[0-9a-f]{64}", legacy_task_sha256) is None:
        raise ValueError("legacy_task_sha256 must be a lowercase SHA-256 digest")
    if not isinstance(events, list) or not events:
        raise ValueError("legacy transcript must contain at least one event")
    required = (
        "event_id", "task_id", "from_state", "to_state", "event_type",
        "actor", "occurred_at", "payload_json", "event_sha256",
    )
    committed_events: list[dict[str, Any]] = []
    previous_id = 0
    for event in events:
        if not isinstance(event, dict) or any(key not in event for key in required):
            raise ValueError("legacy event is missing required transcript fields")
        event_id = event["event_id"]
        if isinstance(event_id, bool) or not isinstance(event_id, int) or event_id <= previous_id:
            raise ValueError("legacy events must have strictly increasing positive event_id values")
        if event["task_id"] != task_id:
            raise ValueError("legacy event task_id mismatch")
        if not isinstance(event["payload_json"], str):
            raise ValueError("legacy payload_json must preserve its original text")
        if not isinstance(event["event_sha256"], str) or re.fullmatch(r"[0-9a-f]{64}", event["event_sha256"]) is None:
            raise ValueError("legacy event digest must be lowercase SHA-256")
        previous_id = event_id
        committed_events.append({key: event[key] for key in required})
    transcript = {
        "format_version": 1,
        "task_id": task_id,
        "legacy_task_sha256": legacy_task_sha256,
        "event_count": len(committed_events),
        "events": committed_events,
    }
    return sha256(_LEGACY_TRANSCRIPT_DOMAIN + canonical_json(transcript)).hexdigest()


__all__ = [
    "StrictJSONError",
    "strict_json_loads",
    "canonical_json",
    "task_payload_sha256",
    "task_payload_sha256_from_json",
    "task_event_genesis_sha256",
    "task_event_v2_sha256",
    "task_legacy_transcript_sha256",
]
