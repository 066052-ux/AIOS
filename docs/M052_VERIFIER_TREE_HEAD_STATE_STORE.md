# M052 F7D Independent Verifier Tree-Head State Store

## Purpose

Persist the highest accepted transparency-log tree head in verifier-controlled
state. A new head may advance only when an RFC 6962 consistency proof connects
it to the previously accepted head. Lower tree sizes and same-size conflicting
roots are terminal conflicts.

## Stored state

One record per pinned `log_id`:

- `tree_size`
- `tree_root_sha256`
- `log_key_id`
- `manifest_epoch`
- `receipt_sha256`
- `accepted_at`

The store is updated transactionally. A failed proof or conflict leaves the
previous high-water record unchanged.

## Bootstrap

The first tree head requires explicit `bootstrap_authorized=True` and an empty
consistency proof. This flag is only an API-level guard; it is not cryptographic
authorization. Production bootstrap must be approved by an independent,
out-of-band trust policy and preserve the approval evidence.

## Verification order

1. Verify the publication receipt signature against pinned log identity/key.
2. Verify exact manifest digest and epoch binding.
3. Verify the inclusion proof.
4. Load the previously retained tree head from verifier-controlled storage.
5. For a larger tree, verify the consistency proof from the old head to the new
   head before transactionally advancing state.
6. Preserve conflicts and failed evidence for incident review.

This adapter assumes step 1–3 have already succeeded. It does not itself verify
the receipt signature or inclusion proof.

## Security boundary

`SQLiteVerifierTreeHeadStore` is a local reference/test adapter only. WAL and
FULL synchronous settings do not make it WORM, tamper-proof against a host
administrator, or administratively independent. Production requires a
separately administered verifier state service, protected backups, access
separation, monotonic recovery controls, and audited restore drills.

This component does not implement log key rotation/revocation policy. A key
change on an unchanged tree head is rejected; rotation must be handled by a
separately authenticated policy and a defined transition protocol.
