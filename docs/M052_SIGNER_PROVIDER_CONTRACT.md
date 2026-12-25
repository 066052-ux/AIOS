# M052 Signer Provider Contract

Status: provider boundary specification; not a production KMS/HSM integration or certification.

## Purpose

The `AnchorSigner` interface separates receipt persistence from private-key custody. A production host may implement the interface with a cloud KMS, hardware security module (HSM), or separately operated signing service.

## Contract

An implementation exposes:

- `key_id`: stable identifier for the exact public-key version used to sign receipts.
- `sign_digest(digest: bytes) -> bytes`: signs exactly the 32-byte SHA-256 receipt digest and returns a 64-byte Ed25519 signature.

The provider must not silently hash the digest again, change the signing algorithm, or sign a serialized receipt instead of the protocol-defined digest. The corresponding public key must be independently published and available to clients for receipt verification.

## Callback adapter

`CallbackAnchorSigner` is a vendor-neutral adapter around a host-provided callback. It stores no private-key bytes and adds no cloud SDK dependency. The callback closure and the external provider remain the host's responsibility.

`Ed25519SeedSigner` is only a local development/test adapter. It retains the seed in process memory and must not be presented as KMS/HSM custody.

## Production requirements

A production KMS/HSM integration must provide evidence for:

1. Non-exportable private-key custody and least-privilege signing permissions.
2. Exact Ed25519 message-signing semantics for the 32-byte receipt digest.
3. Immutable key-version identity in each receipt.
4. Public-key publication and independent signature verification.
5. Rotation overlap: old public keys remain verifiable for historical receipts while new receipts use the new key ID.
6. Revocation policy that does not invalidate historical receipt verification without an explicit protocol decision.
7. Provider audit logs, request correlation, rate limits, availability objectives, timeout budgets, and incident response.
8. Backup/recovery and key-compromise procedures.
9. Fail-closed behavior: provider outage or malformed signature must not advance the anchor stream head or persist a receipt.

The current store calls the signer before writing the new stream head and receipt, within the same SQLite transaction. A provider exception therefore aborts the transaction. This is a local transactional property, not proof of external provider durability or availability.

## Security boundary

The callback adapter does not implement authentication to a cloud provider, IAM policy, network transport, retries, key provisioning, rotation, monitoring, or recovery. Those controls must be supplied and tested by the deployment host.

Passing unit tests for the callback adapter establishes only the local interface contract. It does not certify a KMS/HSM deployment or an independently operated trust domain.
