# M042 MCP Server Adapter

Status: incremental implementation proposal; not a V1.0 release.

## Installation

The MCP dependency is optional and does not enter the KEE core dependency set:

```bash
python -m pip install -e ".[mcp]"
```

Run the local stdio server:

```bash
kee-mcp
```

The server uses the official MCP Python SDK v2 (`mcp>=2,<3`). Python 3.11+ is required.

## Exposed tools

| Tool | Capability | Side effects |
|---|---|---|
| kee_run | Run the existing versioned public API against the local catalog | None |
| kee_search_knowledge | Search the local formula/model registry | None |
| kee_plan_tasks | Build a bounded M037 plan from caller-supplied records | None; plans remain plan_only |
| kee_get_task | Read a task and its audit events | Read-only; only registered when the trusted host injects a store, request-scoped principal resolver and authorization callback |

The adapter does not expose arbitrary Python, shell, SQL, filesystem paths, or URL fetching. No caller-supplied database path is accepted. A task store must be injected by the host, not selected by an MCP caller.

## Input and output limits

- JSON request body: 64 KiB.
- Serialized JSON tool response: 64 KiB.
- Query: 8,000 characters.
- Domains: at most 20 non-empty strings.
- Plan records: at most 100 objects.
- Search/workflow limit: 1–20; maximum proposed tasks: 50.

Oversized or non-JSON-compatible results are rejected with a stable `MCPResponseError`. Results are never silently truncated, so provenance and audit records are not partially returned. Error messages do not echo result contents.

All operations are local and offline. The adapter does not approve tasks, start tasks, invoke handlers, grant permissions, or perform network access.

## Task-read authorization contract (M050)

`kee_get_task` is registered only when all three host dependencies are supplied:

1. `task_store`: host-owned task storage.
2. `resolve_task_principal()`: a trusted, request-scoped resolver returning a non-empty principal ID, or `None`.
3. `authorize_task_read(principal_id, task_id)`: host policy returning the literal boolean `True` only when that principal may read that task.

The resolver and policy execute before the task store is queried. Missing, malformed or oversized principal IDs, a denial, or any callback exception fail closed. The principal is passed as an immutable string value for that invocation; the adapter keeps no shared mutable current-principal state. A caller cannot supply or override the principal through tool arguments.

### Authenticated Streamable HTTP

For an HTTP deployment, configure the MCP SDK v2 resource-server authorization using a real `TokenVerifier` and `AuthSettings`. The host resolver should read the SDK's verifier-produced request-scoped token using:

```python
from mcp.server.auth.middleware.auth_context import get_access_token

def resolve_task_principal() -> str | None:
    token = get_access_token()
    if token is None or not token.subject:
        return None
    return token.subject
```

The token verifier must validate signature/introspection, issuer, audience/resource, expiry and required scopes as appropriate for the deployment. Do not read identity from `ctx.headers`, MCP `_meta`, request IDs, tool arguments or client-controlled headers. The SDK documents `get_access_token()` as returning the verifier-produced `AccessToken` for the current HTTP request and `None` outside authenticated HTTP requests.

The embedding application remains responsible for constructing the server with its `token_verifier` and `auth` settings, and for providing a real verifier. This repository does not ship an identity provider, token verifier, login flow or production HTTP host configuration.

### stdio and in-memory transports

The SDK does not authenticate stdio or in-memory transports with HTTP bearer tokens; `get_access_token()` returns `None` there. A local stdio host may explicitly inject a fixed process principal only when the process boundary itself is trusted and OS-level access is controlled. In-memory tests must inject an explicit test principal. If no trusted process principal can be established, leave `kee_get_task` unregistered.

### Remaining validation boundary

Unit tests can verify resolver behavior, denial ordering, callback failures and principal isolation, but they do not prove a production HTTP deployment is authenticated. A separate host integration test using a real token verifier and authenticated Streamable HTTP transport is still required before claiming live session-bound security or production readiness.

## Validation

CI installs the optional MCP extra and includes an in-memory client/server handshake test using the official SDK. The workflow is configured to validate pull requests targeting both `main` and the M048 integration branch, so stacked M050 changes are tested against the integrated runtime. A successful CI run verifies the adapter against that SDK version; it does not establish deployment-specific authentication or connectivity. The CI trigger applies to stacked integration pull requests as well as direct-to-main pull requests.
