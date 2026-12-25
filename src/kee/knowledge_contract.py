"""Canonical knowledge-record contract shared by KEE modules (M028)."""
from __future__ import annotations

from copy import deepcopy
from datetime import datetime
import json
from hashlib import sha256
from typing import Any

SCHEMA_VERSION = "1.0"
KNOWLEDGE_TYPES = {"fact", "formula", "model", "law", "hypothesis", "inference", "decision_rule", "source"}
KNOWLEDGE_STATUSES = {"verified", "provisional", "hypothesis", "conflicted", "unknown", "deprecated"}
REQUIRED_FIELDS = {"id", "type", "content", "status", "provenance", "created_at", "schema_version"}


def canonical_json(value: Any) -> str:
    """Return deterministic JSON; reject non-JSON values and NaN/Infinity."""
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def record_fingerprint(record: dict[str, Any]) -> str:
    """Hash a canonical record without mutable transport-only metadata."""
    return sha256(canonical_json(record).encode("utf-8")).hexdigest()


def validate_record(record: Any) -> list[str]:
    """Validate the stable cross-module knowledge envelope without external dependencies."""
    if not isinstance(record, dict):
        return ["record must be an object"]
    errors = [f"missing required field: {key}" for key in sorted(REQUIRED_FIELDS - record.keys())]
    if not isinstance(record.get("id"), str) or not record.get("id", "").strip():
        errors.append("id must be a non-empty string")
    if record.get("type") not in KNOWLEDGE_TYPES:
        errors.append("type is not a supported knowledge type")
    if record.get("status") not in KNOWLEDGE_STATUSES:
        errors.append("status is not a supported knowledge status")
    if "content" in record and not isinstance(record["content"], (str, dict, list, int, float, bool, type(None))):
        errors.append("content must be JSON-compatible")
    provenance = record.get("provenance")
    if not isinstance(provenance, list) or not provenance:
        errors.append("provenance must be a non-empty list")
    elif any(not isinstance(item, dict) or not isinstance(item.get("source_id"), str)
             or not item.get("source_id", "").strip()
             or not isinstance(item.get("claim_or_support"), str)
             or not item.get("claim_or_support", "").strip() for item in provenance):
        errors.append("each provenance item requires source_id and claim_or_support")
    for field in ("created_at",):
        value = record.get(field)
        if isinstance(value, str):
            try:
                datetime.fromisoformat(value.replace("Z", "+00:00"))
            except ValueError:
                errors.append(f"{field} must be an ISO-8601 datetime")
        else:
            errors.append(f"{field} must be an ISO-8601 datetime")
    if record.get("schema_version") != SCHEMA_VERSION:
        errors.append(f"schema_version must equal {SCHEMA_VERSION}")
    for field in ("domain", "assumptions", "symbols", "relations"):
        if field in record and not isinstance(record[field], list):
            errors.append(f"{field} must be a list")
    if "domain" in record and isinstance(record["domain"], list):
        if any(not isinstance(x, str) or not x.strip() for x in record["domain"]):
            errors.append("domain entries must be non-empty strings")
    if "symbols" in record and isinstance(record["symbols"], list):
        for symbol in record["symbols"]:
            if not isinstance(symbol, dict) or not isinstance(symbol.get("symbol"), str) or not isinstance(symbol.get("meaning"), str):
                errors.append("each symbol requires symbol and meaning strings")
                break
    if "relations" in record and isinstance(record["relations"], list):
        for relation in record["relations"]:
            if not isinstance(relation, dict) or not isinstance(relation.get("relation"), str) or not isinstance(relation.get("target_id"), str):
                errors.append("each relation requires relation and target_id strings")
                break
    try:
        canonical_json(record)
    except (TypeError, ValueError):
        errors.append("record must contain finite JSON-compatible values")
    return errors


def normalize_record(record: dict[str, Any]) -> dict[str, Any]:
    """Return a detached canonical copy; never mutate caller-owned data."""
    errors = validate_record(record)
    if errors:
        raise ValueError("; ".join(errors))
    return json.loads(canonical_json(deepcopy(record)))
