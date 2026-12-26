# M052 F7D External Transparency Log Verifier

## Purpose

This change adds a verifier for externally issued publication receipts. It does not
implement, host, or operate a transparency log and does not claim external durability.

## Receipt contract

A receipt has an exact schema:

- `protocol`: `kee.anchor.transparency.publication_receipt.v1`
- `log_id`, `log_key_id`: pinned external log identity and key version
- `manifest_sha256`, `epoch`: exact F7D manifest binding
- `leaf_index`, `tree_size`, `tree_root_sha256`: signed tree-head coordinates
- `issued_at`: UTC timestamp ending in `Z`
- `inclusion_proof`: ordered lowercase SHA-256 sibling hashes
- `signature`: 64-byte Ed25519 signature, lowercase hex

The signature covers canonical JSON of every receipt field except `signature`,
prefixed by a dedicated domain separator. Verification requires an out-of-band
pinned `log_id -> log_key_id -> Ed25519 public key` mapping.

## Merkle separation

The existing KEE snapshot commitment in `anti_rollback.py` is a domain-separated
application tree over canonical snapshot entries. This module uses RFC 6962-style
transparency-log hashing: leaf hash `SHA256(0x00 || leaf_bytes)`, node hash
`SHA256(0x01 || left || right)`. The two tree formats and proof types are not
interchangeable.

## Consistency and recovery

`verify_consistency_proof` checks externally supplied old/new tree heads and
their consistency path. Tree-size rollback and same-size root equivocation are
terminal conflicts. The caller must persist the highest accepted tree head in an
independent verifier-controlled store; this module does not provide that custody.

## Production gates

- Operate the log in an administrative domain independent of KEE writers, ARCA,
  witness operators, and verifier operators.
- Provide externally retained signed tree heads and inclusion/consistency proofs.
- Pin log identities and rotate/revoke keys through an authenticated out-of-band
  trust-policy process.
- Persist verifier high-water state outside the log's and KEE's administrative
  domains.
- Exercise outage, stale-head, rollback, equivocation, backup/restore, and key
  rotation recovery procedures.
- Obtain independent security review before production use.

SQLite or any local adapter remains a test/reference mechanism, not WORM or
independent durability evidence.
