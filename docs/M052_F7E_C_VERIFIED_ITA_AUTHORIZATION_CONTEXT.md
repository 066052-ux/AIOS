# M052 F7E-C: Verified ITA Authorization Context

## Purpose

This phase exposes the cryptographically verified ITA authority and the
reconstructed active Root-of-Roots anchor produced by the existing
transaction-bound ITA authorization verifier.

It is a prerequisite for the ARCA Epoch adapter, which must verify an ARCA
authority authorization through the ITA rather than accepting caller-supplied
ARCA public keys.

## API

`verify_ita_authorization_candidate_context(candidate, context, trust_inputs, verification_time)`
returns an immutable `VerifiedITAAuthorizationContext` containing:

- `state`: the `VerifiedDomainState` bound to the exact ITA candidate;
- `authority`: the `VerifiedITAAuthority` returned by the existing Root-of-Roots
  threshold signature verifier;
- `root_anchor`: the active `RootOfRootsTrustAnchor` reconstructed from
  out-of-band genesis pins and the accepted signed Root-of-Roots history.

The existing `verify_ita_authorization_candidate(...)` callback remains
backward-compatible and returns only `.state`.

For later ARCA epochs where the ITA authorization is unchanged, the companion
`verify_accepted_ita_authorization_context(record, context, trust_inputs,
verification_time)` re-verifies the exact current accepted ITA record. It
requires that the supplied record is the one present in the transaction's
current `context.records` snapshot, checks signed generation/predecessor
binding, reconstructs the active Root-of-Roots anchor, and verifies the ITA
authorization signature again. It does not accept an arbitrary historical or
unaccepted record.

## Security properties

- The ITA authorization must be protocol v2 and bind its generation and
  predecessor to the exact candidate and accepted ITA state.
- Root-of-Roots genesis signer keys, threshold, generation, identity and scope
  remain out-of-band verifier inputs.
- The active Root-of-Roots state is reconstructed from the accepted transaction
  record and its signed history before the ITA authorization is checked.
- The returned authority public key is the key authenticated by the Root-of-Roots
  threshold signatures; it is not caller-supplied.
- The context is bound to the exact candidate verified in this invocation. It
  is not a transferable trust anchor and does not prove that the candidate was
  committed by the unified store.
- This phase does not authenticate a Trust Authority Bundle, Approver Root,
  Trust Policy, ARCA key, ARCA Manifest or Transparency Log receipt.
- Timestamp validation does not establish a trusted time source. The unified
  SQLite store remains a local reference implementation, not independent
  production custody.

## Tests

The adapter tests verify the returned authority identity/key, authorization
digest, active Root-of-Roots identity/generation/digest/threshold, the accepted-record snapshot binding, and preserve the original callback return contract.
