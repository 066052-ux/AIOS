# M052 F7E-A Trust State Bundle Protocol

Status: F7E-A protocol primitives and reference verifier. This is not the complete F7E trust-chain verifier, independent state store, deployed ITA, or production trust service.

## 1. Protocol identity

- Protocol: kee.trust.ita.bundle.v1
- Schema version: 1
- Canonical encoding: UTF-8 JSON, sorted object keys, compact separators, no non-finite numbers
- Digest: SHA-256
- Signature: Ed25519
- Timestamp profile: UTC with Z suffix, seconds or exactly six fractional-second digits

The parser rejects duplicate JSON keys, unknown/missing fields, non-canonical byte representations, unsupported algorithms, malformed digests, and invalid nested records.

## 2. Exact bundle fields

The top-level object contains exactly:

| Field | Meaning |
|---|---|
| protocol, schema_version | Fixed protocol and schema identity |
| ita_id, authority_key_id | ITA identity and signing-key version |
| generation, previous_bundle_sha256 | Global monotonic generation and predecessor |
| root_of_roots_generation, root_of_roots_sha256 | Active root-of-roots reference |
| approver_root_generation, approver_root_sha256 | Active approver-root reference |
| policy_id, policy_sequence, policy_sha256 | Active transparency trust policy |
| log_key_registry_sha256 | Complete authorized log-key registry commitment |
| arca_id, arca_key_id, arca_epoch | F7D anti-rollback authority reference |
| arca_manifest_sha256 | Exact F7D manifest digest |
| arca_publication_evidence_sha256 | Digest of external publication/inclusion/retention evidence |
| issued_at, expires_at | Bundle validity window |
| scope | Exact scope identifier, completeness flag, sorted tenant/stream references |
| algorithms | Exact SHA-256, Ed25519 and canonicalization profile |
| revocations | Sorted immutable revocation records |
| audit_change_sha256 | Digest of the approval/change record |

Scope entries are sorted by (tenant_ref, stream_ref) and unique. Revocations are sorted by (object_type, object_id) and unique. A partial scope is explicitly represented by complete=false; it must not be interpreted as global coverage.

## 3. Cryptographic boundaries

The canonical bundle payload excludes its detached signature.

Bundle identity digest:

SHA256("KEE:TRUST:ITA:BUNDLE:DIGEST:V1\\0" || canonical_bundle_bytes)

Ed25519 signing digest:

SHA256("KEE:TRUST:ITA:BUNDLE:SIGNATURE:V1\\0" || canonical_bundle_bytes)

The two domains are distinct from one another and from anchor, witness, gossip, ARCA, approver-root transition, and transparency-policy domains.

The reference verifier requires all of:
- expected ITA identity supplied out-of-band;
- expected authority key ID supplied out-of-band;
- 32-byte Ed25519 public key pinned out-of-band;
- previous generation and predecessor digest supplied from independently protected verifier state;
- verification time supplied by an explicitly trusted caller.

The current F7E-A verifier validates the pinned ITA signature and bundle chain position only. It does not yet prove that the ITA signing key is authorized by the root-of-roots, that the nested root/policy/log-key objects correspond to their referenced digests, or that the ARCA evidence is valid. Those are F7E-B responsibilities. It also does not persist high-water state; that is F7E-C.

## 4. Fixed protocol vector

For the canonical fixture in tests/test_trust_authority_bundle.py::bundle():

- Canonical byte length: 1267
- Bundle digest: 3c6094a854fbc4539e4ce0263f22978b5773f0be4e83807cb8f0afb51b833054
- Signing digest: 9913a44524d66b8e3c95621d7437c8efdbb30efb6be984564015bf84ddcf7b2a

These values are fixed regression vectors. Any change to field encoding, ordering, protocol domains, or canonicalization requires a new protocol version and new vectors.

## 5. Verification and failure behavior

The reference verifier:
1. validates the exact schema and nested records;
2. checks the expected ITA and authority-key identities;
3. checks generation and predecessor against external high-water inputs;
4. checks the trusted verification time against the validity window;
5. verifies the Ed25519 signature;
6. returns an immutable verified summary.

Any failure raises a typed validation or signature error. It does not mutate persistent state because F7E-A has no state-store implementation.

## 6. Explicit non-claims

This module does not implement root-of-roots transition authorization, approver-root chain validation, policy signature validation, log-key registry reconstruction, ARCA manifest/proof verification, trusted-time acquisition, persistent verifier high-water, independent custody, KMS/HSM, external append-only retention, or production deployment.

A successful unit test proves only the exercised reference behavior. It does not prove administrative independence or production security.
