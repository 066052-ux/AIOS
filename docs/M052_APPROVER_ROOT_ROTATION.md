# M052 F7D Approver Root Rotation Contract

## Dual-control transition

An approver-root transition binds the policy identity, monotonic sequence,
predecessor transition digest, validity window, exact digest of the currently
pinned root, complete new approver set, and new-root threshold.

A transition is accepted only when:
- The current root digest matches independently pinned verifier configuration.
- A threshold of distinct current-root members signs the transition.
- A threshold of distinct members from the proposed new root also signs it.
- The sequence and predecessor digest match independently persisted
  transition high-water state.
- The transition is within its UTC validity interval.

The old quorum authorizes replacement; the new quorum proves possession and
acceptance of the proposed new trust root. Neither side alone can rotate roots.

## Trust boundaries

The old root and its approval threshold are out-of-band verifier inputs. The
new root and threshold are signed transition content. Root key material must be
unique within each root. New-root key material must be disjoint from the current root so the new quorum
represents genuinely independent key custody. New approver records are sorted
by identity to enforce a unique canonical representation.

## Persistence and operations

The verifier must persist the accepted transition sequence and digest outside
the policy publisher and KEE writer administrative domains. This module only
verifies evidence and returns a new root snapshot; it does not persist state,
distribute root updates, custody private keys, or authenticate trusted time.

Production requires dual-control key custody, offline recovery material,
revocation and compromise procedures, immutable audit retention, independent
high-water storage, and rehearsed emergency root recovery. Root rotation must
never be triggered by a key identifier supplied by a log receipt.
