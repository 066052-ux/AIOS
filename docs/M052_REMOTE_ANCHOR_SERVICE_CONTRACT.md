# M052 Remote Anchor Service — Implementation Contract

Status: design/implementation contract; not a production security certification.

Base: M052 protocol primitives in PR #39. This contract deliberately reuses the existing protocol and reference store. It does not introduce a second checkpoint format.

## 1. Objective and acceptance boundary

Implement an independently operated HTTP trust-anchor service that accepts signed checkpoints from KEE clients, enforces authenticated tenant access, applies producer-key authorization, persists monotonic stream heads and signed receipts, and supports read-only verification.

The service is independent only when deployed with a separate database, process/operator boundary, authentication authority, and signing-key custody from the local KEE writer. A second process on the same host under the same administrator is useful integration infrastructure, but is not protection against compromise of that administrator.

Gate F is accepted only when:
- an actual HTTP server process and the existing `HTTPSAnchorSubmitter` complete an end-to-end exchange;
- TLS certificate validation, bearer authentication, tenant authorization, producer signature validation, receipt signature validation, idempotent retry, conflict behavior and restart persistence are tested;
- a client cannot choose its effective tenant merely by changing `tenant_id` in JSON;
- the receipt private key is supplied by a signer/provider interface and is not stored in the anchor SQLite database;
- all request and response bodies are bounded at 64 KiB and all JSON parsing is strict;
- failure cases return stable, documented HTTP statuses without leaking credentials or key material.

## 2. Reuse existing protocol contracts

Reuse, without copying or redefining:
- `kee.anchor_protocol`: exact envelope/receipt schemas, canonical JSON, digest domains, Ed25519 primitives;
- `kee.anchor_store`: transactional stream sequencing, predecessor checks, durable receipt/idempotency behavior;
- `kee.anchor_outbox`: local pending/anchored/conflict lifecycle;
- `kee.anchor_http`: HTTPS client, token callback, body limits, redirect rejection;
- `kee.anchor_keys`: current in-memory producer-key registry as a test/reference adapter only.

No endpoint may accept a different envelope schema, recanonicalize fields under a different protocol version, or bypass `SQLiteAnchorService.submit_checkpoint()` acceptance rules.

## 3. HTTP API

### POST /v1/checkpoints

Request media type: `application/json`.

Body is exactly:
```json
{
  "envelope": { "protocol": "kee.anchor.checkpoint.v1" },
  "producer_signature_hex": "<128 lowercase hexadecimal characters>"
}
```
The abbreviated envelope above is illustrative only; the implementation must require the full exact protocol-v1 field set.

Rules:
- reject missing/extra top-level fields, duplicate JSON keys, invalid UTF-8, non-finite numbers, malformed hex and trailing data;
- reject Content-Length above 65,536 bytes before reading; read at most 65,537 bytes to detect overflow;
- reject unsupported content types and transfer encodings unless explicitly implemented safely;
- never trust tenant identity from the request body as authorization evidence;
- authenticate bearer token, resolve a trusted principal, authorize that principal for the envelope tenant, then validate producer identity/key/signature and submit to the store;
- never log Authorization headers, bearer tokens, private keys, or full request bodies.

Success: HTTP 201 for first acceptance, HTTP 200 for an identical idempotent retry. Return the exact signed receipt response contract consumed by `HTTPSAnchorSubmitter`.

### GET /v1/streams/{stream_id}/head

Read-only endpoint. Authenticate and authorize tenant access before lookup. Tenant identity comes from the authenticated principal/authorization decision, not an untrusted query parameter. Return the current sequence and checkpoint digest, or 404 if no stream exists.

### GET /v1/streams/{stream_id}/receipts/{sequence}

Read-only endpoint. Authenticate and authorize tenant access before lookup. Return the persisted receipt and signature or 404. The response must be independently verifiable using the configured anchor public key.

No unauthenticated health endpoint may disclose tenant, stream, receipt, key, or database details. A minimal liveness endpoint may return a constant response only.

## 4. Authentication and tenant authorization interfaces

Define host-injected interfaces:
- `BearerAuthenticator.authenticate(token) -> Principal`
- `TenantAuthorizer.authorize(principal, tenant_id, action) -> bool`

The principal must be derived from a validated credential, not caller-controlled headers or JSON. The service must:
- require exactly one well-formed Bearer authorization value;
- reject absent/invalid/expired/revoked credentials with 401;
- reject an authenticated principal lacking tenant/action permission with 403;
- fail closed on authenticator or authorizer exceptions;
- scope each operation to the authorized tenant;
- avoid accepting a caller-supplied tenant override in query parameters or headers.

The core package must not invent an identity provider or persist bearer tokens. Production host integration must define issuer, audience/resource, expiry, revocation, scopes, tenant mapping, rotation, and audit policy.

## 5. Producer-key authorization

Use an injected `ProducerKeyResolver` contract that resolves a public key for the exact tuple:
`(tenant_id, producer_id, key_id, at_time)`.

The resolver must enforce key activation, expiry, revocation and tenant/producer binding. Unknown, inactive, expired or revoked keys fail closed. A global `Mapping[key_id, public_key]` compatibility resolver is prohibited in the remote service.

The current `StaticProducerKeyRegistry` is suitable for deterministic tests only. Production requires a durable, independently administered registry or identity/KMS-backed resolver and auditable rotation/revocation operations.

## 6. Receipt signing and key custody

Introduce an injected signer interface, conceptually:
- `key_id`
- `sign_receipt_digest(digest: bytes) -> signature: bytes`

The storage/service layer must depend on this interface rather than reading or persisting a raw private seed. The anchor database stores receipt payloads and signatures, never private key material.

Adapters:
- deterministic test signer backed by an ephemeral test key;
- development signer backed by an explicitly supplied environment secret only for local development, with warnings and no production claim;
- production KMS/HSM signer adapter supplied by the deployment host.

The KMS/HSM adapter must define key versioning, rotation overlap, revocation, signer availability, audit logs, recovery, and public-key publication. Do not add a vendor-specific SDK dependency to the core package without a separately reviewed integration decision.

## 7. Persistence and concurrency

Reuse the existing SQLite transactional acceptance logic initially. Requirements:
- database is file-backed; reject plain `:memory:` for multi-connection service use;
- `BEGIN IMMEDIATE` or equivalent serializes stream-head acceptance;
- unique constraints protect (tenant, stream, sequence) and checkpoint digest idempotency;
- same sequence + same digest returns the exact original receipt/signature;
- same sequence + different digest, stale predecessor, gap, or fork returns 409;
- concurrent requests cannot advance one stream twice or create two receipts for one sequence;
- service restart preserves heads and receipts;
- database backup/restore and rollback detection are operational gates, not implied by SQLite transactions.

A single SQLite database on one host is a first deployment adapter, not a horizontally scalable anchor cluster. Multi-node deployment requires a transactional shared store or a single-writer consensus/leader model with explicit fencing.

## 8. HTTP status contract

- 200: identical retry; original receipt returned.
- 201: newly accepted checkpoint.
- 400: malformed request/schema/encoding.
- 401: missing, invalid, expired or revoked bearer credential.
- 403: authenticated principal is not authorized for tenant/action.
- 404: authorized read target does not exist.
- 409: sequence, predecessor, fork or idempotency conflict.
- 413: request body exceeds 64 KiB.
- 415: unsupported media type.
- 429: rate limited; client may retry with backoff.
- 500: unexpected internal failure; response contains no stack trace or secrets.
- 503: temporarily unavailable signer/store/dependency; client may retry.

Producer signature/key rejection should be 401 or 403 according to the deployment's disclosure policy; it must never be accepted. Do not return detailed key-registry state to an untrusted caller.

## 9. Runtime and deployment boundary

The project currently declares only `cryptography` as a runtime dependency. First implementation should use Python standard-library HTTP/TLS primitives unless a separately justified dependency is approved.

A standard-library server is suitable for local integration tests and controlled single-process deployment behind a hardened TLS reverse proxy. It is not automatically a production-grade internet-facing server. Production deployment must document:
- TLS termination, certificate rotation and client trust;
- private network ingress, firewalling, reverse-proxy request limits and rate limits;
- process isolation and least-privilege filesystem/database access;
- independent operator/account boundary from the KEE writer;
- durable backups, restore drills, monitoring, alerting and incident response;
- signer/KMS/HSM availability and key compromise recovery;
- database encryption/access controls and tenant-data retention;
- service availability, retry budgets, backoff and reconciliation.

## 10. Required integration and adversarial tests

Run the server as a separate process bound to a loopback test port, with a temporary file-backed anchor database. Use a locally generated test CA/certificate and the real `HTTPSAnchorSubmitter`; do not substitute an in-process fake transport.

Required tests:
1. valid TLS request, accepted checkpoint and verifiable signed receipt;
2. same request retried returns byte-equivalent receipt/signature;
3. invalid certificate/hostname rejected by client;
4. missing, malformed, expired and revoked bearer credentials -> 401;
5. authenticated principal without tenant permission -> 403;
6. tenant A credential attempting tenant B checkpoint/read -> 403;
7. altered producer signature, unknown/revoked/expired producer key -> rejected;
8. duplicate JSON keys, invalid UTF-8, malformed hex, extra fields, oversized body -> rejected;
9. sequence gap, stale predecessor, replay, same-sequence fork -> 409;
10. concurrent submissions to one stream preserve a single monotonic head;
11. server restart preserves receipt and exact idempotent response;
12. signer unavailable -> 503, no partial stream-head update;
13. injected signer confirms no private key bytes are written to SQLite;
14. response size is bounded and client rejects malformed/oversized responses;
15. local KEE database rewrite does not alter independently persisted remote head/receipt.

Tests on one machine establish protocol and process-boundary integration only. They do not prove resistance to compromise of the machine administrator, host kernel, anchor operator, KMS/HSM account, or both trust domains.

## 11. Gate sequence

- F1: service/authz/signer interfaces and HTTP contract.
- F2: standard-library server and tenant-scoped request handling.
- F3: signer abstraction and durable producer-key resolver contract.
- F4: separate-process TLS end-to-end tests against `HTTPSAnchorSubmitter`.
- F5: restart, concurrency, failure-injection, receipt verification and operational runbook.
- F6: deployment review with genuinely independent trust domains and external key custody.

A passing F1–F5 CI suite is integration evidence, not production certification. F6 requires deployment-specific evidence.

## 12. Explicit non-goals

This contract does not:
- claim that the current SQLite reference service is an independent production anchor;
- claim that in-memory producer-key records are durable or production-safe;
- store anchor signing private keys in SQLite;
- make local SQLite commit and remote anchor acceptance atomic;
- weaken M048 integrity checks, M049 verification, or M051 lifecycle verification;
- authorize merging PR #39, updating `main`, changing the package version, or releasing KEE.
