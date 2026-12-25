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

The server uses the official MCP Python SDK v2 (mcp>=2,<3). Python 3.11+ is required.

## Exposed tools

| Tool | Capability | Side effects |
|---|---|---|
| kee_run | Run the existing versioned public API against the local catalog | None |
| kee_search_knowledge | Search the local formula/model registry | None |
| kee_plan_tasks | Build a bounded M037 plan from caller-supplied records | None; plans remain plan_only |
| kee_get_task | Read a task and its audit events | Read-only; only registered when the trusted host injects a task store |

The adapter does not expose arbitrary Python, shell, SQL, filesystem paths, or URL fetching. No caller-supplied database path is accepted. A task store must be injected by the host, not selected by an MCP caller.

## Input limits

- JSON request body: 64 KiB.
- Query: 8,000 characters.
- Domains: at most 20 non-empty strings.
- Plan records: at most 100 objects.
- Search/workflow limit: 1–20; maximum proposed tasks: 50.

All operations are local and offline. The adapter does not approve tasks, start tasks, invoke handlers, grant permissions, or perform network access. Host identity, authentication, authorization and external side effects remain outside KEE.

## Validation

Unit tests exercise boundary validation, request-size rejection, tool allowlisting and host-injected task-store behavior. CI must install the optional mcp extra and run an actual MCP client/server handshake before the adapter can be considered integration-verified. A passing unit test alone does not establish host connectivity.


## Release gate

The branch CI workflow installs the optional MCP extra and includes an in-memory client handshake test using the official SDK. A successful CI run verifies the adapter against that SDK version; a separate real-host configuration is still required for deployment-specific authentication and connectivity.


## Security hardening

Task reads are exposed only when the trusted host injects both a task store and an authorization callback. The callback must resolve the authenticated MCP session identity and authorize access to the requested task before the store is queried. If no callback is supplied, kee_get_task is not registered. Serialized task responses are size-bounded.


## M050 response bounds

All four exposed tools enforce a 64 KiB serialized JSON response ceiling after producing the complete result:

- `kee_run`
- `kee_search_knowledge`
- `kee_plan_tasks`
- `kee_get_task`

Oversized or non-JSON-compatible results are rejected with a stable `MCPResponseError`. Results are never silently truncated, so provenance and audit records are not partially returned. Error messages do not echo result contents. The response limit is separate from the 64 KiB request limit.

## Authentication boundary — remaining M050 host integration gate

A callback supplied to `create_mcp_server` is trusted host code, but the current adapter contract does not yet supply it with an authenticated per-request principal. It MUST NOT infer identity from tool arguments, request metadata, or client-controlled headers. An embedding HTTP host must pass verifier-authenticated, request-scoped identity into an authorization adapter; stdio/in-memory deployments must explicitly establish a trusted process principal or keep task reads disabled. Shared server instances must not use mutable global “current principal” state.

The response-bound implementation does not claim to complete session-bound authorization or production host security. Those remain open M050 requirements and must be tested with the actual authenticated host transport before release.
