# M052 F7E-C — Unified Trust-Chain High-Water Reference Store

## Purpose

F7E-C adds one coherent persistence boundary for the state already verified by F7E-B. It prevents independently updated local stores from leaving the Root-of-Roots, approver root, Trust Policy, bundle, ARCA manifest and transparency tree at inconsistent checkpoints.

The reference implementation is `src/kee/trust_chain_state.py`.

## Snapshot contents

A `TrustChainHighWater` snapshot binds one scope to:

- trust-bundle generation and digest;
- Root-of-Roots generation and digest;
- approver-root generation and digest;
- Trust Policy sequence and digest;
- ARCA epoch and manifest digest;
- transparency log identity, tree size and root;
- whether the last tree growth had a verified consistency proof;
- whether a signed retention attestation was verified and its retention-until date.

The snapshot identity is a domain-separated SHA-256 over canonical JSON. Observation time is metadata and does not change the identity digest.

## State transition rules

- Initialization is explicit. The verifier must provision the initial state through an out-of-band trusted process; the store never trusts a candidate bundle as its own genesis.
- Updates use SQLite `BEGIN IMMEDIATE`, compare-and-swap against the expected current snapshot digest, append-only history, and one atomic current-state update.
- Bundle generation, policy sequence and ARCA epoch advance exactly one step.
- Root and approver generations may advance over a verified sequence of rotations, but may never roll back or fork at the same generation.
- A same-position/different-digest update is equivocation and fails closed.
- Transparency tree size cannot decrease. Same-size/different-root is equivocation. Tree growth requires a consistency proof already verified against the externally stored prior tree head.
- Exact retries are idempotent. Concurrent writers using the same expected snapshot cannot both advance it.
- Corrupt or non-canonical persisted state is rejected.

## Integration

`build_trust_chain_high_water(chain, policy, arca, previous_state=..., verification_time=...)` accepts only verified F7E-B result objects, binds the candidate to the exact prior snapshot digest, and requires bundle-revocation enforcement to have completed.

The verifier should:
1. Read the current high-water snapshot.
2. Use its root, approver, policy, bundle and ARCA values as the previous-state inputs to the F7E-B verifiers.
3. Use its log tree head as the external previous tree head for consistency verification.
4. Verify the complete candidate chain and bundle revocations.
5. Build the candidate snapshot with that exact `previous_state` and commit with the same `expected_current_sha256` read in step 1. The store rejects a candidate whose embedded previous-state digest differs from the current row.
6. On compare-and-swap conflict, re-read state and re-run verification; do not blindly retry the old candidate.

## Security boundary

`SQLiteTrustChainHighWaterStore` is a local reference adapter. It provides transactionality, crash consistency and concurrency control within one SQLite database; it does not provide independent custody, tamper-resistant hardware, remote quorum, WORM retention, or protection against an administrator who can rewrite the database and its backups.

F7E-C therefore defines the state model and reference semantics, not a production independent trust domain. A production deployment still requires a separately administered state authority, protected backups, authenticated state distribution, recovery controls, and independent monitoring.
