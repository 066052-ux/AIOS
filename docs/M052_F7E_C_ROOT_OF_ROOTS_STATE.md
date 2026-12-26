# M052 F7E-C — Root-of-Roots Verifier State Store

Status: local SQLite reference implementation. This is not an independently administered production trust service.

## Objective

Persist the Root-of-Roots verifier high-water so a process restart cannot silently forget the last accepted root generation. The store is a stateful companion to the stateless F7E-B chain verifier.

## State model

Per `root_id`, the store retains:
- accepted transition sequence;
- transition digest at the current sequence;
- Root-of-Roots generation;
- computed root key-set digest;
- canonical signer identity/public-key snapshot;
- active threshold;
- acceptance timestamp.

An append-only history table stores each accepted transition, detached signatures, old/new key snapshots, old/new thresholds, and transition digest.

## Acceptance protocol

1. First use requires an out-of-band genesis key set, threshold, generation and matching pinned digest. The store never bootstraps from a candidate transition or bundle.
2. Each transition is verified against the database's current root, threshold, sequence and predecessor digest inside a `BEGIN IMMEDIATE` transaction.
3. Both old-root approval and new-root acceptance thresholds must verify.
4. The verifier's minimum threshold cannot be lowered by a transition.
5. The new root must not reuse key material from the active root or any root generation retained in history.
6. Only after successful verification are history and current head updated in the same transaction.
7. An exact retry is re-verified against its stored predecessor and returns idempotently. A same-sequence different digest is rejected as equivocation.
8. Rollback, sequence gaps, invalid signatures, wrong root identity, corrupt stored snapshots, and failed transitions do not advance state.

## API

- `RootOfRootsStateStore.bootstrap(...)`: explicitly persist the out-of-band genesis pin.
- `RootOfRootsStateStore.accept_transition(...)`: verify and atomically persist one transition.
- `get(root_id)`: inspect current high-water.
- `history(root_id)`: inspect append-only accepted transition metadata.

The store can also accept the first transition without a prior `bootstrap` call, but only when the caller supplies the full external genesis pin in that call; verification and state advancement remain one transaction.

## Boundaries and non-claims

- SQLite WAL and `synchronous=FULL` provide local transactional behavior, not independent administrative custody, remote replication, WORM retention, hardware-backed keys, or protection against an administrator who can rewrite the database and its backups.
- This store persists Root-of-Roots rotation high-water only. It does not atomically commit bundle, approver-root, policy, ARCA epoch and transparency tree-head state together.
- The existing F7E-B verifier still requires externally supplied anchors and time. Production deployment must place the state authority outside the KEE writer, ITA publisher, ARCA and transparency-log operator trust domains.
- A future unified verifier acceptance transaction may coordinate all chain high-water values. Until then, do not claim whole-chain atomic persistence from this component.

## Validation

GitHub Actions on the exact feature-branch head is the validation authority. Test coverage includes external bootstrap, transition verification, persistence/restart, exact retry, same-sequence equivocation, rollback, sequence gaps, invalid signatures, historical key reuse, conflicting bootstrap and corrupt-state rejection.
