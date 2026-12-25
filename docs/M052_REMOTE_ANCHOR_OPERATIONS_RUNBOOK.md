# M052 Remote Anchor — Operations Runbook

Status: deployment checklist and operational contract. This document is not evidence that a production deployment exists.

## 1. Trust-domain prerequisites

Before accepting production checkpoints, the operator must document and independently control:

- the anchor service account, host, network boundary and administrator group;
- the anchor database and its backup destination;
- the identity authority that authenticates callers and maps them to tenants;
- the producer-key registry and its administrative/audit trail;
- the receipt-signing KMS/HSM key, its policy, administrators and recovery process;
- the KEE writer environment, which must not be able to rewrite the remote anchor database or administer its signing key.

A second process, database file, container or VM under the same administrator is not an independent trust domain.

## 2. Deployment readiness checklist

Do not expose the reference HTTP server directly to the public internet. Before controlled deployment:

1. Put the service behind a reviewed TLS termination layer or a separately reviewed TLS server configuration.
2. Enforce TLS 1.2 or later, certificate hostname validation, automated certificate renewal and tested trust-store rotation.
3. Restrict ingress to approved client networks; apply request-rate and connection limits at the edge.
4. Integrate a real bearer-token verifier with issuer, audience, expiry, revocation, scope and tenant mapping checks.
5. Integrate a tenant authorizer that fails closed on policy backend failure.
6. Use a tenant-scoped durable producer-key resolver. Do not enable the legacy global `key_id -> public key` mapping for remote multi-tenant service.
7. Use a host-managed KMS/HSM signer. Do not deploy `Ed25519SeedSigner` as production custody.
8. Restrict database and backup access to the anchor operator; encrypt storage and backups according to the deployment's data classification.
9. Configure structured security events without logging bearer tokens, private keys or full checkpoint request bodies.
10. Define availability objectives, alert thresholds, escalation ownership and a tested rollback procedure.

## 3. Key lifecycle

For producer keys:

- Register the new public key under the exact tenant, producer and key-version tuple before activation.
- Set a bounded validity interval and document the activation time.
- Permit a controlled overlap between old and new keys.
- Confirm producers have switched before revoking the old key.
- Record approver, operator, reason, timestamp and resulting registry version.
- Treat revocation as a forward-looking acceptance control; preserve historical receipt verification material for audit.

For the anchor signing key:

- Provision a non-exportable key in the approved KMS/HSM.
- Publish and pin the corresponding public-key version for independent receipt verification.
- Define rotation overlap, signing-key disablement, compromise response and public-key archival.
- Test provider outage and recovery without allowing stream-head advancement on signing failure.
- Never place signing private-key material in the anchor SQLite database, KEE database, logs or backup artifacts.

## 4. Backup and recovery

The operator must define:

- backup frequency and retention;
- encrypted off-host backup location;
- database and registry consistency requirements;
- restore authorization and separation of duties;
- restore-time verification of schema, stream heads, receipt signatures and registry history;
- recovery-point and recovery-time objectives.

After restore, compare the recovered remote head against an independently retained checkpoint of the latest known heads. A database restore alone does not detect rollback to an older but internally consistent database. Production acceptance requires an independently protected anti-rollback reference or an explicitly accepted residual risk.

Run and record a restore drill before production use and at the agreed recurring interval. The drill must demonstrate that the restored service does not silently accept a fork or lower sequence.

## 5. Monitoring and alerting

At minimum, monitor:

- process health and request latency;
- 401/403 authentication and authorization denials;
- 409 stream conflicts and repeated idempotent retries;
- 429 rate limiting and 5xx dependency failures;
- signer latency, failure rate and key-version identity;
- producer-key resolver availability and stale registry state;
- database size, disk capacity, WAL growth, lock contention and backup age;
- stream-head sequence progression and reconciliation backlog.

Alert on signer or registry unavailability, unexpected key-version changes, backup expiry, repeated conflict spikes, restore/rollback events and any mismatch between independently observed stream heads.

Metrics and logs must avoid bearer tokens, private keys and sensitive checkpoint payloads.

## 6. Incident response

For suspected producer-key compromise:

1. Preserve audit evidence and identify affected tenant/producer/key versions.
2. Revoke the compromised key through the approved registry workflow.
3. Register and distribute a replacement key using the documented overlap procedure.
4. Identify checkpoints accepted during the exposure window and assess their provenance.
5. Preserve affected receipts; do not rewrite history to conceal the incident.

For suspected anchor signer compromise:

1. Stop new checkpoint acceptance if signature integrity cannot be trusted.
2. Preserve database, audit logs, KMS/HSM audit records and relevant public-key versions.
3. Disable the compromised signing key through the KMS/HSM authority.
4. Establish a new signing-key version and publish its public key through the trusted distribution channel.
5. Reconcile the last independently verified stream heads before resuming.
6. Document whether historical receipts remain trustworthy or require explicit incident annotations.

## 7. Release gates

A production deployment is not accepted solely because repository tests pass. Require documented evidence for:

- independent operator and administrative boundaries;
- live identity-provider and tenant-authorization integration;
- non-exportable KMS/HSM signing custody;
- producer-key rotation and revocation drills;
- backup restore and anti-rollback controls;
- monitoring, alerting and incident-response exercises;
- capacity, concurrency and failure-recovery tests under deployment-representative load;
- security review of network exposure, dependencies, configuration and data retention.

## 8. Current implementation boundary

The repository currently provides protocol primitives, a standard-library HTTP adapter, a file-backed SQLite reference anchor/producer-key registry, signer/resolver interfaces and automated CI integration tests. These components do not themselves provide production IAM, independent administration, KMS/HSM custody, certificate automation, rate limiting, high availability, anti-rollback, backup operations or incident response.
