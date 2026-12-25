"""Versioned public request/response facade for the KEE runtime (M041).

The facade deliberately delegates to the existing orchestrator. It does not
create a second workflow, perform network access, or execute host side effects.
"""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from .knowledge_repository import KnowledgeRepository
from .orchestrator import run_pipeline

API_VERSION = "1.0"
_REQUIRED_REQUEST_KEYS = {"api_version", "request_id", "payload"}


class KEEAPIError(ValueError):
    """Raised when a versioned public API request is invalid."""


def execute_request(
    request: Mapping[str, Any],
    *,
    registry: KnowledgeRepository | None = None,
) -> dict[str, Any]:
    """Execute one KEE request using the stable versioned envelope.

    Request:
        {"api_version": "1.0", "request_id": "...", "payload": {"query": "..."}}

    The response preserves the orchestrator's detailed step statuses and
    limitations rather than collapsing qualified or partial results.
    """
    if not isinstance(request, Mapping):
        raise KEEAPIError("request must be an object")

    missing = _REQUIRED_REQUEST_KEYS.difference(request.keys())
    if missing:
        raise KEEAPIError(f"missing required request fields: {', '.join(sorted(missing))}")

    version = request["api_version"]
    if version != API_VERSION:
        raise KEEAPIError(f"unsupported api_version: {version!r}; expected {API_VERSION!r}")

    request_id = request["request_id"]
    if not isinstance(request_id, str) or not request_id.strip():
        raise KEEAPIError("request_id must be a non-empty string")

    payload = request["payload"]
    if not isinstance(payload, Mapping):
        raise KEEAPIError("payload must be an object")

    result = run_pipeline(dict(payload), registry=registry)
    return {
        "api_version": API_VERSION,
        "request_id": request_id,
        "status": result["status"],
        "result": result,
    }
