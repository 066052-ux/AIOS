# M052 Independent Anti-Rollback Checkpoint Contract

Status: Gate F7D protocol contract. This document specifies an independent recovery reference for witness and verifier state. It is not an implementation, production deployment, certification, or proof that an external authority is configured.

## 1. Objective

F7D protects the latest known witness and verifier high-water state from silent rollback caused by restoring an older database, deleting local observation history, replacing a storage volume, or presenting different histories after recovery.

A signed anchor receipt and a signed witness record prove that particular keys signed particular statements. They do not prove that a service still retains its newest accepted state. A separate anti-rollback authority must retain externally protected checkpoints of that state.

The anti-rollback checkpoint authority MUST be outside the effective administrative control of:
- the KEE writer;
- the remote anchor operator;
- every individual witness operator;
- the operator responsible for the local gossip observation ledger.

A second database, bucket, project, region, or account is not an independent authority if the same privileged administrator can rewrite both the service state and its recovery reference.

## 2. Security roles

The protocol separates four roles:

1. **Anchor** — signs accepted producer checkpoints and retains anchor receipts.
2. **Witness set** — independently verifies anchor receipts and signs monotonic witness records.
3. **Gossip verifiers** — exchange signed witness heads and preserve peer observations and conflicts.
4. **Anti-rollback checkpoint authority (ARCA)** — independently retains signed snapshots of the latest known witness/verifier state.

ARCA is not another witness vote and does not validate business events. It protects a recovery reference. Its signing keys, storage retention policy, administrators, audit trail and recovery process MUST be independent of the first three roles.

For stronger assurance, ARCA publication and storage should use separate administrative controls, such as independently administered signing authority plus retention-locked append-only storage or a separately operated transparency log. A single cloud account with several services is not sufficient separation.

## 3. Checkpoint manifest

Protocol identifier:

`kee.anchor.anti_rollback.checkpoint.v1`

A canonical manifest contains exactly:
- `protocol`: fixed protocol identifier;
- `checkpoint_authority_id`: stable ARCA identity;
- `authority_key_id`: signing-key version;
- `epoch`: positive, strictly increasing global checkpoint generation;
- `previous_manifest_sha256`: previous manifest digest, null only for genesis;
- `created_at`: canonical UTC timestamp;
- `policy_id`: active witness and anti-rollback policy version;
- `scope`: declared tenant/stream coverage and snapshot semantics;
- `entries_root_sha256`: Merkle root of canonical per-stream entries;
- `entry_count`: number of entries committed by the root;
- `witness_membership_digest`: digest of the pinned witness membership/key-version policy;
- `verifier_set_digest`: digest of the authorized verifier/observer set;
- `software_protocol_versions`: explicit protocol/schema versions included in this checkpoint.

The authority signs a domain-separated SHA-256 digest of the canonical manifest. The signature domain MUST be distinct from checkpoint, anchor receipt, witness record, quorum, gossip and challenge domains.

A manifest is immutable. Any change to scope, entry root, policy, epoch, predecessor or version requires a new manifest and signature. A manifest must never be edited in place.

## 4. Per-stream entries and Merkle commitment

Each canonical per-stream entry contains:
- opaque tenant reference;
- stream identifier or privacy-preserving stream reference;
- highest observed anchor sequence;
- highest accepted witness sequence;
- checkpoint digest at the retained head;
- anchor receipt digest at the retained head;
- witness record digest at the retained head;
- latest verified peer-head sequence/digest summary;
- unresolved conflict count and conflict-set digest;
- local observation-ledger generation/checkpoint digest;
- last successful reconciliation generation.

The entry MUST distinguish:
- anchor accepted head;
- local witness accepted head;
- highest peer head observed;
- quorum-verified state;
- unresolved gossip conflicts.

These values MUST NOT be collapsed into one generic “current sequence.” A stream may have an anchored checkpoint but no witness quorum, or may have peer observations ahead of its own witness state.

Entries are sorted by a protocol-defined stable key and encoded using canonical JSON. The Merkle construction MUST specify leaf hashing, internal-node hashing, odd-node behavior, empty-tree behavior, tree depth and proof encoding. Leaf and internal-node domains MUST be distinct. Fixed test vectors are required before implementation.

The manifest root commits to the complete declared scope. A partial snapshot MUST identify its exact scope and MUST NOT be presented as a complete repository-wide or tenant-wide snapshot.

### F7D reference encoding profile

The reference implementation uses canonical UTF-8 JSON (sorted keys, compact separators, no non-finite numbers). Entries are sorted lexicographically by `(tenant_ref, stream_ref)` and duplicate keys are rejected. A leaf is `SHA256(LEAF_DOMAIN || canonical_entry_bytes)`; an internal node is `SHA256(NODE_DOMAIN || left_32_bytes || right_32_bytes)`. If a level has an odd number of nodes, its final node is duplicated as its own right sibling. The empty-tree root is `SHA256(EMPTY_DOMAIN)`. Inclusion paths are ordered leaf-to-root and each step records `side` (`left` or `right`) plus the sibling SHA-256 digest. The leaf, node and empty domains are distinct protocol constants in `src/kee/anti_rollback.py`; changing any encoding rule requires a new protocol version and fixed vectors.

## 5. Publication and retention

An ARCA publisher:
1. obtains a consistent snapshot from authorized witness and verifier sources;
2. verifies signatures, policy versions, per-stream sequence/predecessor chains and unresolved conflict records;
3. constructs canonical entries and the Merkle root;
4. assigns the next epoch and binds the previous accepted manifest digest;
5. signs the manifest using the ARCA signing key;
6. submits the exact manifest, signature and required inclusion proof to independently controlled append-only storage;
7. verifies durable acceptance and retention-lock status;
8. returns a signed publication receipt referencing the manifest digest, epoch, storage log position and retention policy version.

The publisher MUST NOT report success before the external storage confirms durable acceptance. An ambiguous timeout remains pending; retry the exact same manifest and idempotency key.

Retention requirements:
- append-only or WORM-style retention controls prevent silent replacement/deletion during the required period;
- deletion or retention-policy changes require independent multi-party authorization and immutable audit;
- signing-key history and public keys remain available for historical verification;
- backups of manifests and inclusion proofs are held outside the ARCA runtime;
- at least one verifier retains the latest verified manifest digest independently of the ARCA service endpoint.

A signed manifest stored only in mutable storage controlled by the signer is not sufficient anti-rollback protection.

## 6. Verifier high-water state

Each independent verifier stores:
- highest accepted epoch;
- corresponding manifest digest;
- previous-manifest chain checkpoint;
- latest verified external log position;
- retention/inclusion proof;
- policy and authority key versions used for verification.

The verifier state itself MUST be protected from the same restore operation that may affect the witness or gossip database. Acceptable mechanisms may include a separately administered remote verifier, a hardware-backed monotonic counter, independently retained transparency-log position, or another reviewed external state authority.

If every verifier and its external checkpoint are restored together from the same stale backup, rollback detection has not been achieved.

## 7. Recovery comparison and classification

After any restore, failover, suspected data loss or verifier migration, the recovered service MUST compare its state with the newest independently verified ARCA manifest.

| Condition | Classification | Required action |
|---|---|---|
| Recovered state matches manifest entries and chains | `recovery_consistent` | Permit normal operation after verification |
| Recovered head is lower than externally checkpointed head | `rollback_detected` | Freeze acceptance for affected streams; preserve evidence; incident review |
| Same epoch but different manifest digest | `checkpoint_equivocation` | Preserve both signed manifests and storage proofs; security incident |
| Recovered state is ahead of latest manifest | `uncheckpointed_progress` | Verify complete signed chains; publish a new checkpoint before declaring protected recovery |
| Manifest epoch is lower than verifier high-water | `authority_rollback_suspected` | Reject as stale; query independent replicas/logs |
| Manifest chain predecessor is missing or invalid | `checkpoint_chain_invalid` | Fail closed; recover historical proof or escalate |
| Manifest inclusion/retention proof is absent | `external_durability_unproven` | Do not claim protected recovery |
| ARCA unavailable | `recovery_pending` | Do not silently downgrade to local-only acceptance |

Recovery MUST NOT lower the verifier's retained epoch or per-stream high-water marks. A restored service that is behind the external reference must not accept new checkpoints for affected streams until a documented reconciliation procedure has resolved the gap.

A service may have legitimate uncheckpointed progress since the last ARCA publication. That state is not automatically malicious, but it is not protected by the latest external checkpoint. It requires complete chain verification and a new durable checkpoint before the recovery assurance claim is restored.

## 8. Conflict preservation and incident handling

On rollback or equivocation:
- retain the recovered database and backup as forensic evidence;
- retain the external manifest, signature, inclusion/retention proof and verifier high-water record;
- retain all conflicting witness records and gossip observations;
- stop automatic head advancement for affected tenant/stream scopes;
- notify the independent security/operations authority;
- record the decision, approvers, evidence digests and recovery action;
- require explicit multi-party authorization to resume.

Never repair a fork by overwriting one history with another. Resolution must append a signed reconciliation record that references both conflicting evidence sets and explains the chosen recovery path. Historical evidence remains retained.

## 9. Failure and availability semantics

- ARCA unavailable: publication/recovery is pending; do not claim the new state is externally checkpointed.
- Signer unavailable: no manifest acceptance or epoch advancement.
- Storage unavailable: no publication success; exact retry only.
- Inclusion/retention proof missing: publication is unverified.
- Conflicting epoch or root: terminal security conflict until independent review.
- Stale backup: rollback detected; do not auto-promote.
- Partial scope: label explicitly; do not infer coverage outside the declared scope.
- Clock skew: timestamp warning; epoch and hash chain remain the primary ordering controls.
- Policy/key rotation: verify old manifests using archived public-key history and explicit policy transition records.

The system may continue local event capture during an external checkpoint outage only if the outbox and user-visible state remain explicit that external anti-rollback protection is pending. It MUST NOT report the new state as fully witnessed or recovery-protected.

## 10. Required acceptance tests

- Canonical manifest encoding and fixed signature vectors.
- Merkle leaf/node domain separation and fixed vectors for empty, singleton, odd and multi-level trees.
- Valid manifest signature and inclusion/retention proof accepted.
- Modified manifest, invalid signature, unknown key version or wrong policy digest rejected.
- Epoch must increase by exactly one and bind the previous manifest digest.
- Exact publication retry is idempotent; same epoch with a different digest is a conflict.
- Lower epoch cannot replace verifier high-water state.
- Recovered lower per-stream witness head is classified as rollback.
- Same epoch with different root preserves both manifests and raises equivocation.
- Ahead-of-manifest state remains uncheckpointed until full chain verification and new publication.
- Partial-scope manifest cannot satisfy full-scope recovery.
- ARCA signer/storage outage does not advance epoch or report success.
- Missing inclusion proof does not count as durable publication.
- Restart and backup restore preserve independent verifier high-water state.
- Key rotation retains historical verification while enforcing forward-use policy.
- Cross-tenant snapshot and proof queries are authorization-bound.

## 11. Implementation gates

F7D implementation acceptance requires:
- canonical manifest schema and fixed test vectors;
- deterministic Merkle tree and proof verifier;
- ARCA signer abstraction and immutable publication interface;
- append-only external storage adapter with verified retention/inclusion evidence;
- independent verifier high-water storage;
- recovery comparison and conflict classification;
- failure injection, restore drills, replay, equivocation, partial-scope and key-rotation tests;
- a deployment topology and access matrix proving independent administrative control.

No production assurance claim may be made from unit tests alone. Production acceptance requires a witnessed restore drill, independent operator sign-off, key-custody evidence, retention-policy evidence and monitoring/incident-response validation.

## 12. Residual risks

- ARCA compromise can undermine the recovery reference unless its signer, storage and verifier high-water controls are independently separated.
- Collusion between ARCA and witness operators can conceal rollback.
- An attacker may exploit the interval between checkpoint publications; define and publish the maximum tolerated exposure window.
- A compromised source or producer can submit false business events that are nevertheless correctly anchored and witnessed.
- Merkle inclusion proves membership in a committed snapshot, not truthfulness of source events or completeness beyond the declared scope.
- This contract provides no production deployment, operational availability, legal timestamp assurance or security certification. The F7D local SQLite publication and verifier adapters are reference/test implementations only; their `durable` result is explicitly false and they do not satisfy ARCA administrative independence, WORM retention or external high-water requirements.
