# M052 F7K — Writer-Side Fencing Reference

## Purpose

This module demonstrates the last enforcement point in a fencing design:
each write-capable target remembers the highest token it has accepted and
rejects writes carrying an older token.

## Contract

- State is scoped by tenant, stream, and writer identity.
- A writer advances only to a strictly greater token.
- Repeating the same token for the same drill is idempotent.
- A lower token, or an equal token bound to a different drill, is rejected.
- A write is authorized only when both token and drill match the writer's
  currently accepted fencing state.
- The local event history is append-only through SQLite triggers.

## Critical ordering

The failover control plane must obtain a new token and advance the fence on
every write-capable target before enabling writes through the new writer.
Every mutation path must call the target's fence check immediately before
the mutation. A writer that has not received the new token may still accept
its previous token; this reference implementation cannot prevent that
distributed race.

## Production boundary

SQLite is a local reference/test implementation only. It is not a linearizable
cross-region authority, consensus protocol, replicated fencing service, or
WORM audit store. The triggers do not defend against a privileged database
administrator. Production needs a durable shared token authority, independent
writer-side enforcement on every mutation path, authenticated target identity,
key custody/rotation/revocation, replay protection, and failure-injection tests.

The module does not issue tokens, authenticate signatures, discover the
authoritative writer inventory, or perform failover. It demonstrates only
per-writer monotonic acceptance and exact-token write authorization.
