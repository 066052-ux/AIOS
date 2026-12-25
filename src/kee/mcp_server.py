"""Optional MCP adapter for the KEE public API (M042).

The adapter exposes bounded, offline operations only. It never executes plans,
runs shell/Python, performs network access, or grants host permissions.
"""
from __future__ import annotations

from dataclasses import asdict
import json
from typing import Any, Callable

from .api import API_VERSION, execute_request
from .registry import KnowledgeRegistry
from .workflow import run_knowledge_evolution_workflow

MAX_REQUEST_BYTES = 64 * 1024
MAX_RESPONSE_BYTES = 64 * 1024
MAX_QUERY_CHARS = 8_000
MAX_DOMAINS = 20
MAX_RECORDS = 100
MAX_PRINCIPAL_CHARS = 256


class MCPInputError(ValueError):
    """Raised when an MCP request exceeds the adapter's bounded contract."""


class MCPResponseError(RuntimeError):
    """Raised when a tool result exceeds the adapter's response contract."""


def _check_size(value: Any) -> None:
    try:
        encoded = json.dumps(value, ensure_ascii=False, allow_nan=False).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise MCPInputError("input must be JSON-compatible") from exc
    if len(encoded) > MAX_REQUEST_BYTES:
        raise MCPInputError(f"request exceeds {MAX_REQUEST_BYTES} bytes")


def _check_response_size(value: Any) -> None:
    """Reject oversized JSON results without truncating provenance or audit data."""
    try:
        encoded = json.dumps(value, ensure_ascii=False, allow_nan=False).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise MCPResponseError("tool response is not JSON-compatible") from exc
    if len(encoded) > MAX_RESPONSE_BYTES:
        raise MCPResponseError(f"tool response exceeds {MAX_RESPONSE_BYTES} bytes")


def _validate_query(query: str) -> str:
    if not isinstance(query, str) or not query.strip():
        raise MCPInputError("query must be a non-empty string")
    if len(query) > MAX_QUERY_CHARS:
        raise MCPInputError(f"query exceeds {MAX_QUERY_CHARS} characters")
    return query.strip()


def _validate_domains(domains: list[str] | None) -> list[str]:
    if domains is None:
        return []
    if not isinstance(domains, list) or len(domains) > MAX_DOMAINS:
        raise MCPInputError(f"domains must be a list of at most {MAX_DOMAINS} strings")
    if any(not isinstance(item, str) or not item.strip() for item in domains):
        raise MCPInputError("domains must contain non-empty strings")
    return [item.strip() for item in domains]


def _sdk_access_token_subject() -> str | None:
    """Resolve the verified subject from the SDK's request-scoped auth context."""
    try:
        from mcp.server.auth.middleware.auth_context import get_access_token
    except ImportError:
        return None
    access_token = get_access_token()
    if access_token is None:
        return None
    subject = getattr(access_token, "subject", None)
    if not isinstance(subject, str) or not subject.strip():
        return None
    return subject.strip()


def create_mcp_server(
    *,
    registry: KnowledgeRegistry | None = None,
    task_store: Any | None = None,
    resolve_task_principal: Callable[[], str | None] | None = None,
    authorize_task_read: Callable[[str, str], bool] | None = None,
    token_verifier: Any | None = None,
    auth: Any | None = None,
):
    """Create an MCPServer; the official SDK is an optional dependency.

    HTTP authentication is enabled only when the host supplies both an SDK
    TokenVerifier and AuthSettings. The SDK verifies each bearer token and
    exposes its verified AccessToken in request context. If no explicit host
    resolver is supplied, task reads use AccessToken.subject as principal.
    For stdio, the host must inject an explicit trusted process principal;
    SDK access tokens do not exist on stdio or in-memory transports.

    Task reads are registered only when a task store, principal resolver and
    authorization callback are all present. Never derive identity from tool
    arguments, MCP metadata, request IDs, client-controlled headers, or shared
    mutable "current principal" state. The host remains responsible for
    selecting a real issuer, validating signatures/introspection, audience,
    expiry and revocation, and defining authorization policy.
    """
    if (token_verifier is None) != (auth is None):
        raise ValueError("token_verifier and auth must be supplied together")

    try:
        from mcp.server import MCPServer
    except ImportError as exc:
        raise RuntimeError(
            'MCP support is optional; install it with: pip install "kee-engine[mcp]"'
        ) from exc

    catalog = registry or KnowledgeRegistry.default()
    if token_verifier is not None:
        server = MCPServer(
            "KEE Knowledge Evolution Engine",
            token_verifier=token_verifier,
            auth=auth,
        )
    else:
        server = MCPServer("KEE Knowledge Evolution Engine")

    # An explicit host resolver is suitable for a trusted local process or a
    # host-managed identity adapter. For authenticated HTTP, the default is
    # the SDK's verifier-produced AccessToken.subject from the current request.
    principal_resolver = resolve_task_principal
    if principal_resolver is None and token_verifier is not None:
        principal_resolver = _sdk_access_token_subject

    @server.tool()
    def kee_run(query: str, domains: list[str] | None = None, retrieval: bool = True) -> dict[str, Any]:
        """Run a bounded local KEE pipeline; no network or external side effects."""
        clean_query = _validate_query(query)
        clean_domains = _validate_domains(domains)
        if not isinstance(retrieval, bool):
            raise MCPInputError("retrieval must be a boolean")
        payload = {
            "query": clean_query,
            "domains": clean_domains,
            "retrieval": {"enabled": bool(retrieval), "limit": 5},
        }
        _check_size(payload)
        result = execute_request({
            "api_version": API_VERSION,
            "request_id": "mcp-local",
            "payload": payload,
        }, registry=catalog)
        _check_response_size(result)
        return result

    @server.tool()
    def kee_search_knowledge(
        query: str, domains: list[str] | None = None, limit: int = 5
    ) -> dict[str, Any]:
        """Search the local formula/model catalog and return provenance metadata."""
        clean_query = _validate_query(query)
        clean_domains = _validate_domains(domains)
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 20:
            raise MCPInputError("limit must be an integer from 1 to 20")
        _check_size({"query": clean_query, "domains": clean_domains, "limit": limit})
        report = asdict(catalog.search_report(clean_query, domains=clean_domains, limit=limit))
        _check_response_size(report)
        return report

    @server.tool()
    def kee_plan_tasks(
        query: str,
        records: list[dict[str, Any]],
        domains: list[str] | None = None,
        limit: int = 10,
        max_tasks: int = 20,
    ) -> dict[str, Any]:
        """Create a non-executable plan from supplied records; never executes it."""
        clean_query = _validate_query(query)
        clean_domains = _validate_domains(domains)
        if not isinstance(records, list) or len(records) > MAX_RECORDS:
            raise MCPInputError(f"records must be a list of at most {MAX_RECORDS} objects")
        if any(not isinstance(item, dict) for item in records):
            raise MCPInputError("each record must be an object")
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 20:
            raise MCPInputError("limit must be an integer from 1 to 20")
        if not isinstance(max_tasks, int) or isinstance(max_tasks, bool) or not 0 <= max_tasks <= 50:
            raise MCPInputError("max_tasks must be an integer from 0 to 50")
        _check_size({"query": clean_query, "records": records, "domains": clean_domains,
                     "limit": limit, "max_tasks": max_tasks})
        result = run_knowledge_evolution_workflow(
            clean_query, records, domains=clean_domains, limit=limit, max_tasks=max_tasks
        )
        _check_response_size(result)
        return result

    if (
        task_store is not None
        and callable(principal_resolver)
        and callable(authorize_task_read)
    ):
        @server.tool()
        def kee_get_task(task_id: str) -> dict[str, Any]:
            """Read a task only after request-scoped host identity authorization."""
            if not isinstance(task_id, str) or not task_id.strip() or len(task_id) > 200:
                raise MCPInputError("task_id must be a non-empty string of at most 200 characters")
            clean_task_id = task_id.strip()

            # Both callbacks are trusted host code. Any exception or malformed
            # principal fails closed, before the task store is queried.
            try:
                principal_id = principal_resolver()
                if (
                    not isinstance(principal_id, str)
                    or not principal_id.strip()
                    or len(principal_id) > MAX_PRINCIPAL_CHARS
                ):
                    raise PermissionError("host authorization denied")
                principal_id = principal_id.strip()
                if authorize_task_read(principal_id, clean_task_id) is not True:
                    raise PermissionError("host authorization denied")
            except Exception as exc:
                raise PermissionError("host authorization denied") from None

            item = task_store.get_task(clean_task_id)
            if item is None:
                result = {"status": "not_found", "task_id": clean_task_id}
            else:
                result = item
            _check_response_size(result)
            return result

    return server


def main() -> None:
    """Run the local stdio MCP server."""
    create_mcp_server().run()


__all__ = [
    "MCPInputError", "MCPResponseError", "MAX_REQUEST_BYTES", "MAX_RESPONSE_BYTES",
    "MAX_QUERY_CHARS", "MAX_PRINCIPAL_CHARS", "create_mcp_server", "main",
]
