# M052 F7E-C ITA Authorization Adapter — Phase 3B

Status: protocol-v2 transaction-bound adapter. This is a verifier component,
not a deployed Independent Trust Authority.

## Protocol binding

The adapter accepts only ITA authorization protocol v2. The signed object adds:
- authorization_generation
- previous_authorization_sha256

Candidate sequence must equal the signed authorization_generation. Candidate
predecessor_sha256 must equal previous_authorization_sha256. Genesis generation
1 has no predecessor; later generations must bind the exact prior accepted
candidate object digest. V1 remains available to legacy bootstrap flows but is
not accepted by this transaction-bound adapter.

## Root trust reconstruction

The adapter requires an already accepted Root-of-Roots record in the same
VerifierValidationContext snapshot. It reconstructs the active root from the
out-of-band genesis pins plus the complete signed rotation history and the
current accepted transition. Historical transitions are verified at their
recorded accepted_at times. The ITA authorization is then checked against the
reconstructed root generation, digest, signer set and threshold.

## Security boundaries

- Root genesis identity, keys, threshold, generation and scope are provisioned
  out of band.
- ITA identity, authority key identity and scope are independently pinned in
  verifier configuration.
- V2 signatures cover the authorization generation and predecessor digest.
- The adapter does not write persistence; UnifiedVerifierStateStore remains
  the transaction coordinator.
- The adapter requires an accepted Root-of-Roots record; same-batch uncommitted
  root state is not treated as accepted historical trust.
- Verification time is caller supplied and is not independently trusted.
- SQLite remains a local reference adapter, not independent production custody.

## Validation

GitHub Actions must pass on the exact PR head before reporting test totals.
