# M052 F7K — Lease Authority Coordinator Adapter

## Purpose

This change connects the lease authority contract to the existing F7K
coordinator's fencing-token issuer/verifier callbacks. It does not replace
the coordinator ledger or deploy a production authority.

## Handoff behavior

1. The adapter binds the prior lease to the coordinator's tenant, stream,
   source region, and fencing domain.
2. Before issuing a successor token, it asks the authority to validate the
   previous owner lease. Provider outage, malformed evidence, or a current
   previous lease blocks the handoff.
3. Only an authoritative expired, revoked, or superseded result is accepted
   as terminal evidence.
4. The adapter requests a successor lease for the target owner/region using
   a stable drill-scoped idempotency key.
5. It validates exact scope and requires strictly higher fencing token, lease
   epoch, and owner generation, plus a non-rolled-back authority term.
6. It revalidates the successor lease before returning its token.
7. The coordinator's existing token verification callback revalidates the
   successor both before and immediately before executor invocation.
8. If the successor lease becomes non-current, the coordinator withholds
   executor invocation and quarantines the stream.

## Source-owner evidence clarification

The existing F7K structural check requiring active_writer_regions to equal
the source region is treated as a last-recorded-owner assertion only. It is
not treated as proof that the unavailable source still holds a valid lease
or is currently able to write. The authority adapter separately proves the
prior lease is terminal before acquiring a successor lease.

An authority outage is never interpreted as expiry. A health observation
alone is never interpreted as lease revocation. The source owner identity
and region must match the previous lease grant.

## Integration surface

src/kee/fencing_authority_adapter.py provides
FencingAuthorityCoordinatorAdapter. Pass its issue_token and verify_token
methods to coordinate_disaster_recovery as fencing_token_issuer and
verify_fencing_token. The adapter is process-local; the authority provider
and coordinator's durable operation ledger remain separate responsibilities.

## Tests

The integration tests exercise a full reference failover through the
coordinator and per-writer fence stores. They cover successful expired-lease
handoff, active prior-lease rejection, authority outage, source-region
binding, successor revocation before executor invocation, and rejection of
the former primary's token.

The test authority is single-process only. It does not establish production
linearizability, crash safety, partition safety, or cryptographic authenticity.

## Production boundary

Production requires a durable linearizable authority, authenticated lease
proofs, a trusted authority clock, a versioned write-target inventory,
independent enforcement by every writer, signed writer receipts, durable
coordinator claims, and tested partition/failover behavior. The adapter
does not supply those services. Passing CI is not production security
certification.