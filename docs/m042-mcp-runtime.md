# M042 — MCP Runtime Adapter

## Purpose

Expose the existing KEE runtime to MCP-compatible Agent hosts without creating
a second reasoning pipeline. The adapter delegates every inference request to
the versioned M041 `execute_request` API.

## Installation

Install the optional dependency:

```bash
pip install "kee-engine[mcp]"
```

Start the stdio server:

```bash
python -m kee.mcp_server
```

The MCP server uses stdio and does not open an HTTP listener.

## Tools

### `kee_health`

Read-only runtime metadata: engine version, API version, supported tool names,
and an explicit `side_effects: false` declaration.

### `kee_execute`

Runs an explicitly supplied KEE pipeline request through M041. Inputs:

- `query`: required non-empty question.
- `task_type`: optional task classification.
- `domains`: optional domain hints.
- `options`: optional existing `run_pipeline` stage configuration.
- `request_id`: optional caller-provided correlation identifier.

The adapter prevents `options` from overriding the reserved query, task type,
and domain fields. It does not enable stages unless the caller explicitly
supplies their configuration.

## Security boundary

- No shell, filesystem, network, credential, or database mutation tools are
  exposed.
- The server uses stdio; the host controls process launch and environment.
- No task handler or scheduler execution is triggered by this adapter.
- The adapter does not promote hypotheses or provisional knowledge to verified.
- Hosts remain responsible for process isolation, tool allowlists, and user
  authorization.

## Validation

The test suite covers delegation, envelope construction, input validation,
reserved-field protection, and health metadata. A real MCP client/server
transport smoke test and supported-version matrix remain release gates.

M042 is an optional adapter, not a standalone V1.0 release.
