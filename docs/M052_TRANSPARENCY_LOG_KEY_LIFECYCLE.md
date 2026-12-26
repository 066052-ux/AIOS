# M052 F7D Transparency-Log Signing-Key Lifecycle

## Trust model

The verifier accepts log signing keys only from an out-of-band pinned registry.
A publication receipt's `log_key_id` selects a record; it never supplies or
establishes a public key. The static registry is an immutable configuration
snapshot and does not authenticate its own updates.

## Key record

Each record binds:

- `log_id` and `key_id`
- raw 32-byte Ed25519 public key
- `not_before` and optional `not_after`
- optional `revoked_at`

The registry rejects duplicate identities and reused public-key material under
different key versions for the same log. A receipt is accepted only when its
signed `issued_at` falls inside the key's validity interval. Unknown, expired,
and revoked keys fail closed. Revocation is strict: once a key is marked
revoked, this registry rejects it even for earlier receipt timestamps. This
avoids treating a potentially compromised key's self-asserted timestamp as
sufficient historical trust.

## Rotation procedure

1. Generate a new key in the log's protected signing environment.
2. Independently authenticate the new public key and its log identity through
   the verifier's trust-policy process.
3. Publish a new immutable registry snapshot with a bounded overlap window.
4. Verify receipts under the new key and retain the policy version/evidence.
5. Revoke the old key through the same independently authenticated process.
6. Preserve the previous registry snapshot and audit trail for incident review.

This module does not implement remote key discovery, self-signed key transitions,
KMS/HSM custody, or trust-policy distribution. A registry update must not be
authorized solely by the old or new log key.

## Security boundary

The registry validates policy data supplied by its caller. Production must
protect policy authorship, approval, distribution, rollback prevention, and
audit records in an administrative domain independent of the transparency log,
KEE writers, ARCA, and witness operators.

The receipt's `issued_at` is signed but is not independently trusted time by
itself. Production acceptance should also retain externally observed receipt
and tree-head times and apply a documented trusted-time policy.
