# M052 F7E-C Trust Policy Domain Verifier Adapter

## Scope

The adapter verifies trust-policy candidates using the currently accepted
Approver Root state and reconstructs the accepted Approver Root generations
from out-of-band genesis keys. Policy history is revalidated at each recorded
acceptance time against the root generation recorded with that policy.

## Candidate and evidence binding

- Candidate subject and scope must match verifier pins.
- Candidate sequence equals the signed policy sequence.
- Candidate predecessor digest binds the exact accepted unified-state object.
- Evidence carries the active Approver Root generation and digest.
- Historical policy entries carry their own acceptance time and root generation
  and digest; history must exactly extend the previously accepted policy record.
- Each policy signature set is checked against the corresponding reconstructed
  root keyset and the maximum of its threshold and verifier minimum.

## Log-key registry

The signed policy's complete log-key set is validated by the existing
trust-policy primitive and produces an immutable policy-derived
StaticTransparencyLogKeyRegistry. The registry digest is derivable from the
verified policy. This adapter does not operate a transparency log or persist
log keys independently.

## Security boundary

Approver Root genesis pins remain out-of-band. Verification time and
accepted_at originate from the caller/SQLite reference store and are not
trusted time. The adapter is a verifier callback in the unified local SQLite
transaction, not independent production custody, remote quorum storage, or
WORM retention.
