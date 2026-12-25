# M052 Remote Anchor — Threat Model and Production Trust Architecture

Status: security design baseline for Gate F6. This document records intended controls and residual risks; it is not a penetration-test report, deployment attestation, or security certification.

## 1. Security objective

M052 provides independently verifiable evidence that a tenant-scoped producer submitted a checkpoint and that the remote anchor accepted it at a particular stream sequence with a signed receipt.

The security objective is not to make the local KEE database immutable. It is to make unauthorized rewriting, deletion, rollback, forgery or equivocation detectable by a verifier that retains independently protected trust material.

The anchor is an evidence service. It does not prove that the source events were truthful, that the producer software was uncompromised, or that the business interpretation of those events was correct.

## 2. Protected assets

| Asset | Required security property | Primary authority |
|---|---|---|
| Producer private signing keys | Confidentiality and controlled use | Producer / producer KMS |
| Producer public-key records | Authenticity, tenant binding, lifecycle audit | Independent producer-key registry |
| Anchor receipt-signing private key | Non-exportability, least-privilege signing | Anchor KMS/HSM authority |
| Anchor public-key history | Authentic distribution and long-term availability | Independent trust publication channel |
| Stream heads and receipts | Integrity, monotonic acceptance, durable retention | Anchor storage authority |
| Tenant identity and permissions | Authentication, authorization, isolation | Identity provider and policy authority |
| Audit/security events | Integrity, retention, restricted access | Independent audit/logging authority |
| Backup and anti-rollback references | Recoverability and rollback detection | Separate backup/verification authority |
| Local KEE outbox | Durable retry and reconciliation | KEE writer |

## 3. Trust boundaries and required topology

Production topology must separate both technical access and administrative authority:

1. **KEE writer domain** — produces checkpoints and holds only its own producer signing capability. It may submit and read authorized receipts; it must not administer the anchor host, anchor database, producer registry or anchor signing key.
2. **Identity and policy domain** — authenticates service identities, issues short-lived credentials and maps subjects to tenants/actions. The anchor trusts validated claims from this authority, not tenant identifiers supplied in JSON.
3. **Anchor service domain** — runs the HTTP API, applies tenant authorization, resolves producer public keys, verifies producer signatures, commits monotonic stream state and returns signed receipts.
4. **Anchor key-custody domain** — owns the non-exportable receipt-signing key and signing policy. The anchor process receives narrowly scoped sign capability, not raw private-key material.
5. **Registry administration domain** — controls tenant/producer/key-version registration, activation and revocation with audited approvals.
6. **Backup and independent verification domain** — stores encrypted backups and independently retained stream-head/checkpoint references. Anchor administrators must not be able to silently rewrite both the database and the anti-rollback reference.
7. **Security monitoring domain** — receives security events and alerts with access controls separate from the application runtime.

A different process, container, database file, virtual machine or cloud project does not by itself create an independent trust domain if the same privileged administrators can control all of them.

### Minimum logical flow

`KEE producer -> authenticated TLS channel -> identity/policy validation -> tenant authorization -> producer-key resolution -> producer-signature verification -> transactional anchor store -> KMS/HSM receipt signing -> signed receipt -> independent client verification`

The receipt-signing operation must occur before the anchor transaction commits the new stream head and receipt. A signer/provider error must abort the transaction. The current SQLite reference implementation tests this local property; a production provider must be tested against the same failure contract.

## 4. Adversaries and assumptions

Consider at least these adversaries:

- a compromised KEE application or local database administrator;
- a malicious or compromised tenant user;
- a producer whose signing key is stolen;
- a malicious tenant attempting cross-tenant lookup or key substitution;
- an attacker replaying, delaying, duplicating or modifying network requests;
- a compromised anchor application account;
- a malicious or compromised anchor operator;
- a compromised identity, registry, KMS/HSM or backup administrator;
- a cloud account, CI runner, dependency or build pipeline compromise.

Assumptions that must be explicitly accepted or independently mitigated:

- Ed25519 and SHA-256 remain cryptographically suitable for this protocol and implementation.
- Trust roots and public-key distribution are authentic.
- The identity provider and key registry correctly bind principals, tenants, producers and key versions.
- The KMS/HSM signs the exact protocol-defined 32-byte digest using the expected Ed25519 key version.
- At least one verifier retains a trustworthy checkpoint or stream-head reference outside the anchor operator's control.
- Clock synchronization is monitored where validity windows and revocation timestamps are enforced.

If an authority is compromised, do not describe the system as secure against that authority. Record the affected trust boundary and the available independent evidence.

## 5. Threats, controls and residual risk

| Threat | Required control | Evidence / residual risk |
|---|---|---|
| Local KEE database rewrite | Remote independently administered anchor; signed receipts; independent verifier-held heads | Same-host CI process tests do not establish this boundary |
| Forged producer checkpoint | Tenant/producer/key-version scoped resolver; Ed25519 verification | Producer key theft remains a provenance compromise |
| Cross-tenant access | Principal-derived tenant identity; per-action authorizer; tenant-scoped store lookups | Authorization provider compromise remains in scope |
| Replay or duplicate submission | Exact idempotency binding; monotonic sequence/predecessor rules | Retry behavior is covered by CI; production rate limiting remains external |
| Stream fork / concurrent conflicting writes | Transactional serialization and conflict response | Distributed multi-node consensus is not implemented |
| Receipt forgery | Non-exportable anchor signing key; client-side signature verification | Compromise of signer authority can forge receipts |
| Signer outage | Fail closed; no head/receipt commit; bounded timeout and alerting | Availability depends on provider and network |
| Key rotation race | Versioned key IDs, overlap window, audited activation/revocation | Historical verification requires retaining public-key history |
| Registry tampering | Independent registry authority, signed/audited changes, version history | Current SQLite registry is a reference adapter, not an independent control plane |
| Database rollback | Independently protected monotonic head references and reconciliation | Internally consistent old backups can still roll back history |
| Backup deletion/corruption | Encrypted off-host backups, immutable retention where appropriate, restore drills | Backup success is not proven by unit tests |
| Credential theft | Short-lived scoped credentials, rotation, revocation, secret redaction | Token issuer and runtime remain trusted |
| TLS downgrade/MITM | TLS 1.2+, hostname validation, certificate lifecycle, restricted ingress | Production termination/proxy configuration requires separate review |
| Resource exhaustion | Edge rate limits, request/connection limits, quotas, capacity monitoring | Reference HTTP server is not a hardened internet-facing edge |
| Malicious dependency/build | Pinned/reviewed dependencies, provenance, protected CI, artifact signing | Repository tests alone do not attest supply chain |
| Sensitive data leakage | No credentials/private keys/full request bodies in logs; restricted telemetry | Production log pipeline requires inspection |

## 6. Security invariants

Production implementation and acceptance tests must preserve all of these invariants:

1. The authenticated principal, not the request payload, determines the tenant identity.
2. Every producer key lookup binds the exact `(tenant_id, producer_id, key_id)` tuple.
3. Unknown, expired, revoked, malformed or cross-tenant producer keys fail closed.
4. A checkpoint is accepted only after exact schema validation, producer signature verification, sequence/predecessor validation and tenant authorization.
5. A receipt names the exact anchor signing-key version used to sign it.
6. The anchor private key is never stored in SQLite, application configuration, logs or backups.
7. Signer failure, malformed signature or transaction failure cannot advance the stream head or leave a receipt partially committed.
8. An identical retry returns the exact previously persisted receipt; a conflicting checkpoint cannot replace accepted history.
9. Historical public keys remain available for verifying historical receipts, even after forward-looking revocation.
10. Restoring an older database must not silently make the service accept a lower stream head as current.
11. Local outbox state is not marked anchored until a remote receipt is verified against a trusted anchor public key.
12. A CI test, local process boundary or reference SQLite database is never represented as proof of independent production administration.

## 7. Anti-rollback and equivocation strategy

A hash chain and signed receipts make modification detectable only relative to a trusted retained reference. An attacker who can replace the entire anchor database and all local verifier state may construct a self-consistent older or alternate history.

Production must therefore choose and document at least one independently protected strategy, preferably with more than one:

- publish signed stream-head checkpoints to an append-only external transparency service;
- have independent verifiers periodically retain signed heads outside the anchor operator's administrative domain;
- replicate signed head records to a separately administered immutable/WORM retention system;
- require reconciliation against a second independently operated witness before high-assurance acceptance.

The witness record should bind tenant, stream, sequence, checkpoint digest, predecessor digest, anchor key ID and observation time. Witnesses must detect lower sequence numbers and conflicting digests for the same stream/sequence. Define quorum, outage and disagreement behavior before deployment; do not silently accept a witness timeout as successful anti-rollback validation.

No witness or consensus mechanism is implemented by this document. The selected mechanism requires a separate design, threat review and integration tests.

## 8. Key lifecycle and recovery requirements

### Producer keys
- Provision and register public keys under a unique tenant/producer/key-version tuple.
- Authenticate registry administration separately from checkpoint submission.
- Require approval and audit metadata for registration, activation, replacement and revocation.
- Permit a bounded overlap for planned rotation.
- Preserve historical public keys and registry evidence for audit.
- Treat compromise revocation as forward-looking acceptance control; separately annotate affected historical checkpoints.

### Anchor signing keys
- Provision a non-exportable Ed25519 key in the selected KMS/HSM.
- Grant only the anchor runtime identity permission to sign the protocol digest.
- Pin and publish the matching public-key version through an independent trust channel.
- Keep prior public keys available for receipt verification after rotation.
- Define emergency disablement, replacement, recovery and compromise notification.
- Test exact digest semantics, provider timeout, malformed output and unavailable-key behavior.

### Recovery
- Back up anchor data and registry history using a documented consistency strategy.
- Keep backup credentials and retention administration separate from anchor runtime administration.
- On restore, validate schema, receipts, stream chains, key history and independently retained heads.
- Refuse service activation if restored heads are lower than or conflict with independent witness records.
- Record RPO/RTO objectives and evidence from recurring restore drills.

## 9. Production acceptance evidence

Do not mark Gate F6 production-ready until evidence is attached for every item:

- [ ] Architecture diagram naming actual operators, accounts, hosts, network zones and trust roots.
- [ ] Access-control matrix proving KEE operators cannot administer anchor storage or anchor signing keys.
- [ ] Live identity-provider integration tests for issuer, audience, expiry, revocation, tenant mapping and least privilege.
- [ ] Live producer registry tests for tenant isolation, audit, rotation and revocation.
- [ ] Live KMS/HSM evidence: non-exportable key, exact Ed25519 digest semantics, key-version identity, least privilege and audit.
- [ ] TLS configuration review, certificate issuance/renewal and trust-root rotation evidence.
- [ ] Independent anti-rollback/witness design and conflict/outage tests.
- [ ] Backup/restore drill with independent-head reconciliation.
- [ ] Monitoring, alert routing, incident runbooks and a completed response exercise.
- [ ] Load, concurrency, fault-injection and recovery tests under deployment-representative conditions.
- [ ] Dependency and build provenance review, threat review and independent security assessment.
- [ ] Documented residual risks, risk owners and explicit acceptance.

A checked box requires a linked artifact, test result or signed operational record. A design statement alone is not evidence.

## 10. Current repository boundary

Current repository components include the M052 protocol primitives, transactional SQLite reference anchor/outbox, HTTP adapter, HTTPS client, signer and producer-key resolver interfaces, file-backed SQLite reference producer registry, separate-process CI integration tests and an operations runbook.

They do not yet constitute a production deployment. In particular, no live cloud KMS/HSM, production identity provider, independent registry control plane, independent anti-rollback witness, production TLS edge, backup/restore drill, production monitoring, multi-node consensus or independent security assessment is evidenced by the current CI suite.

Gate F6 therefore establishes the threat model and acceptance contract. Subsequent implementation gates must connect actual providers and produce verifiable deployment evidence without weakening the protocol invariants above.
