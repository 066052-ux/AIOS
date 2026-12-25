"""Contract tests for the optional M042 MCP adapter."""
from __future__ import annotations

import importlib.util
from unittest.mock import patch

import pytest


pytest.importorskip("mcp")

from kee import mcp_server


def test_health_is_read_only_and_reports_versions():
    result = mcp_server.kee_health()
    assert result["status"] == "ok"
    assert result["api_version"] == "1.0"
    assert result["side_effects"] is False
    assert result["capabilities"] == ["kee_execute"]


def test_execute_delegates_to_versioned_api():
    expected = {"api_version": "1.0", "request_id": "request-1", "status": "completed", "result": {}}
    with patch.object(mcp_server, "execute_request", return_value=expected) as execute:
        result = mcp_server.kee_execute(
            "Check Newton's second law",
            task_type="RESEARCH",
            domains=["physics"],
            options={"retrieval": {"enabled": True}},
            request_id="request-1",
        )
    assert result == expected
    envelope = execute.call_args.args[0]
    assert envelope["api_version"] == "1.0"
    assert envelope["request_id"] == "request-1"
    assert envelope["payload"] == {
        "query": "Check Newton's second law",
        "task_type": "RESEARCH",
        "domains": ["physics"],
        "retrieval": {"enabled": True},
    }


@pytest.mark.parametrize("query", ["", "   ", None])
def test_execute_rejects_empty_query(query):
    with pytest.raises(ValueError, match="query must be a non-empty string"):
        mcp_server.kee_execute(query)


def test_options_cannot_override_reserved_fields():
    with pytest.raises(ValueError, match="reserved fields"):
        mcp_server.kee_execute("query", options={"query": "overridden"})


def test_execute_rejects_invalid_domains():
    with pytest.raises(ValueError, match="domains must be a list"):
        mcp_server.kee_execute("query", domains="physics")


def test_execute_rejects_non_object_options():
    with pytest.raises(ValueError, match="options must be an object"):
        mcp_server.kee_execute("query", options=["invalid"])
