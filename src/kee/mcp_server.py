"""Optional MCP server adapter for the versioned KEE public API (M042).

The adapter is intentionally thin: all reasoning is delegated to M041's
execute_request facade. It exposes no filesystem, shell, network, or mutation
tools. Install the optional MCP extra before starting this server.
"""
from __future__ import annotations

from typing import Any
from uuid import uuid4

from . import __version__
from .api import API_VERSION, KEEAPIError, execute_request

try:
    from mcp.server.fastmcp import FastMCP
except ImportError as exc:  # pragma: no cover - exercised in minimal installs
    raise RuntimeError(
        "MCP runtime dependencies are missing; install kee-engine[mcp]"
    ) from exc


mcp = FastMCP(
    "Knowledge Evolution Engine",
    instructions=(
        "Evidence-aware knowledge runtime. Tools are read-only and execute "
        "only explicitly supplied KEE pipeline stages. Results may be "
        "provisional and must not be treated as verified facts without evidence."
    ),
)


@mcp.tool()
def kee_health() -> dict[str, Any]:
    """Return runtime and API versions; performs no inference or state change."""
    return {
        "status": "ok",
        "engine_version": __version__,
        "api_version": API_VERSION,
        "capabilities": ["kee_execute"],
        "side_effects": False,
    }


@mcp.tool()
def kee_execute(
    query: str,
    task_type: str | None = None,
    domains: list[str] | None = None,
    options: dict[str, Any] | None = None,
    request_id: str | None = None,
) -> dict[str, Any]:
    """Run an explicitly configured KEE pipeline through the stable M041 API.

    options may contain existing run_pipeline stage configurations such as
    retrieval, validation, synthesis, discovery, research_cycle, or evidence
    evaluation. It cannot override query, task_type, or domains.
    """
    if not isinstance(query, str) or not query.strip():
        raise ValueError("query must be a non-empty string")
    if task_type is not None and not isinstance(task_type, str):
        raise ValueError("task_type must be a string or null")
    if domains is not None and (
        not isinstance(domains, list) or any(not isinstance(item, str) for item in domains)
    ):
        raise ValueError("domains must be a list of strings")
    if options is not None and not isinstance(options, dict):
        raise ValueError("options must be an object")

    reserved = {"query", "task_type", "domains"}
    collisions = reserved.intersection(options or {})
    if collisions:
        raise ValueError(f"options cannot override reserved fields: {', '.join(sorted(collisions))}")

    payload: dict[str, Any] = {"query": query}
    if task_type is not None:
        payload["task_type"] = task_type
    if domains is not None:
        payload["domains"] = domains
    payload.update(options or {})

    envelope = {
        "api_version": API_VERSION,
        "request_id": request_id or str(uuid4()),
        "payload": payload,
    }
    try:
        return execute_request(envelope)
    except KEEAPIError:
        raise
    except (ValueError, TypeError, KeyError) as exc:
        # Keep validation failures actionable without exposing tracebacks.
        raise ValueError(str(exc)) from exc


def main() -> None:
    """Run the MCP server over stdio for local Agent hosts."""
    mcp.run(transport="stdio")


if __name__ == "__main__":  # pragma: no cover
    main()
