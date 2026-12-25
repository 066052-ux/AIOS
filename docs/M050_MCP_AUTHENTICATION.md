# M050 MCP Authentication and Task-Read Security

## Authenticated Streamable HTTP

The KEE adapter accepts two host-supplied SDK objects:

- `token_verifier`: an MCP Python SDK v2 `TokenVerifier` implementation.
- `auth`: the paired SDK `AuthSettings` resource-server configuration.

They must be supplied together. KEE does not ship an identity provider, issue tokens, store production secrets, or implement JWT signature verification/token introspection. The embedding host must provide a real verifier and issuer/resource configuration. Never use the static verifier from tests in production.

The SDK verifies each HTTP bearer token before protocol handling. Inside `kee_get_task`, KEE calls the SDK's request-scoped `get_access_token()` and uses the verifier-produced `AccessToken.subject` as the principal. A missing token, rejected token, missing subject, malformed subject, or authorization callback result other than the literal boolean `True` fails closed. The task store is not queried before authorization succeeds.

The verifier/host must validate token signature or introspection result, issuer, audience/resource, expiry, revocation policy, and any required claims. Configure `AuthSettings.required_scopes` for the resource server. The host's `authorize_task_read(principal_id, task_id)` remains responsible for task ownership and application-specific authorization.

## Local stdio boundary

The SDK's authenticated HTTP access token is unavailable on stdio and in-memory transports. A stdio deployment must inject an explicit `resolve_task_principal` callback that returns a trusted process identity, or omit task store/authorization injection so `kee_get_task` is not registered. Never accept identity from tool arguments, MCP metadata, request IDs, or client-controlled headers.

## Test coverage

The M050 tests cover:

- missing and malformed principals;
- callback exceptions and malformed authorization results;
- cross-principal denial before store access;
- concurrent request-context isolation;
- authenticated Streamable HTTP using a test-only verifier;
- missing bearer token returning HTTP 401;
- verified subject-based task authorization for Alice and denial for Bob.

The HTTP integration test uses a static in-memory verifier solely to exercise the SDK middleware and request context. It is not a production identity provider or a substitute for deployment-specific verifier tests.

## Remaining deployment gate

Before production deployment, the embedding host must integrate its actual identity provider/token verifier, configure exact issuer and resource URLs, and add integration tests for its signature/introspection, audience, expiry, revocation and scope policy. KEE's repository-level HTTP test proves the SDK wiring and per-request subject propagation; it does not prove any external identity provider's correctness.
