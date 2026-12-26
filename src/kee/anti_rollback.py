"""M052 F7D anti-rollback primitives and local reference adapters.

SQLite adapters in this module are deterministic test/reference components only.
They do NOT establish administrative independence, WORM retention, or external
monotonic state. Production deployment must provide those controls separately.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from typing import Protocol

from kee.anchor_protocol import canonical_json

MANIFEST_PROTOCOL = "kee.anchor.anti_rollback.checkpoint.v1"
MANIFEST_DOMAIN = b"KEE:ANCHOR:ANTI_ROLLBACK:MANIFEST:V1\0"
LEAF_DOMAIN = b"KEE:ANCHOR:ANTI_ROLLBACK:MERKLE:LEAF:V1\0"
NODE_DOMAIN = b"KEE:ANCHOR:ANTI_ROLLBACK:MERKLE:NODE:V1\0"
EMPTY_DOMAIN = b"KEE:ANCHOR:ANTI_ROLLBACK:MERKLE:EMPTY:V1\0"
PUBLICATION_PROTOCOL = "kee.anchor.anti_rollback.publication.v1"
RECOVERY_CLASSIFICATIONS = frozenset({
    "recovery_consistent", "rollback_detected", "checkpoint_equivocation",
    "uncheckpointed_progress", "authority_rollback_suspected",
    "checkpoint_chain_invalid", "external_durability_unproven",
    "recovery_pending",
})
_MANIFEST_FIELDS = frozenset({
    "protocol", "checkpoint_authority_id", "authority_key_id", "epoch",
    "previous_manifest_sha256", "created_at", "policy_id", "scope",
    "entries_root_sha256", "entry_count", "witness_membership_digest",
    "verifier_set_digest", "software_protocol_versions",
})
_ENTRY_FIELDS = frozenset({
    "tenant_ref", "stream_ref", "anchor_sequence", "witness_sequence",
    "checkpoint_sha256", "anchor_receipt_sha256", "witness_record_sha256",
    "peer_head_sequence", "peer_head_sha256", "quorum_verified",
    "unresolved_conflict_count", "conflict_set_sha256",
    "observation_generation", "observation_ledger_sha256",
    "last_reconciliation_epoch",
})
_SCOPE_FIELDS = frozenset({"scope_id", "complete", "tenant_streams"})


class AntiRollbackError(ValueError):
    """Malformed evidence or invalid anti-rollback state transition."""


class AntiRollbackConflictError(AntiRollbackError):
    """A same-epoch fork or immutable-record conflict was detected."""


class AntiRollbackAuthenticationError(AntiRollbackError):
    """A manifest signature or trust binding could not be verified."""


class AuthoritySigner(Protocol):
    @property
    def key_id(self) -> str: ...
    def sign_digest(self, digest: bytes) -> bytes: ...


class AppendOnlyPublicationStore(Protocol):
    def publish(self, *, manifest_sha256: str, epoch: int, payload: bytes,
                idempotency_key: str) -> Mapping[str, object]: ...


class VerifierHighWater(Protocol):
    def accept(self, *, epoch: int, manifest_sha256: str,
               previous_manifest_sha256: str | None) -> str: ...
    def get(self) -> Mapping[str, object] | None: ...


def _identifier(value: object, field: str) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > 256:
        raise AntiRollbackError(f"{field} must be a non-empty identifier")
    if any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise AntiRollbackError(f"{field} contains control characters")
    value.encode("utf-8", errors="strict")
    return value


def _digest(value: object, field: str, *, nullable: bool = False) -> str | None:
    if nullable and value is None:
        return None
    if (not isinstance(value, str) or len(value) != 64
            or any(c not in "0123456789abcdef" for c in value)):
        raise AntiRollbackError(f"{field} must be lowercase SHA-256 hex")
    return value


def _positive(value: object, field: str, *, allow_zero: bool = False) -> int:
    minimum = 0 if allow_zero else 1
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise AntiRollbackError(f"{field} must be an integer >= {minimum}")
    return value


def _timestamp(value: object) -> str:
    if not isinstance(value, str) or not value.endswith("Z"):
        raise AntiRollbackError("created_at must be a canonical UTC timestamp ending in Z")
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as exc:
        raise AntiRollbackError("created_at is invalid") from exc
    if parsed.utcoffset().total_seconds() != 0:
        raise AntiRollbackError("created_at must be UTC")
    return value


def validate_entry(entry: Mapping[str, object]) -> dict[str, object]:
    if not isinstance(entry, Mapping) or set(entry) != _ENTRY_FIELDS:
        raise AntiRollbackError("snapshot entry fields mismatch")
    item = dict(entry)
    for field in ("tenant_ref", "stream_ref"):
        _identifier(item[field], field)
    for field in ("anchor_sequence", "witness_sequence", "peer_head_sequence",
                  "unresolved_conflict_count", "observation_generation",
                  "last_reconciliation_epoch"):
        _positive(item[field], field, allow_zero=True)
    for field in ("checkpoint_sha256", "anchor_receipt_sha256",
                  "witness_record_sha256", "peer_head_sha256",
                  "conflict_set_sha256", "observation_ledger_sha256"):
        _digest(item[field], field, nullable=(field in {
            "checkpoint_sha256", "anchor_receipt_sha256", "witness_record_sha256",
            "peer_head_sha256", "conflict_set_sha256", "observation_ledger_sha256"
        }))
    if not isinstance(item["quorum_verified"], bool):
        raise AntiRollbackError("quorum_verified must be boolean")
    if item["witness_sequence"] > item["anchor_sequence"]:
        raise AntiRollbackError("witness sequence cannot exceed anchor sequence")
    if item["peer_head_sequence"] < item["witness_sequence"]:
        raise AntiRollbackError("peer head cannot be below local witness head")
    canonical_json(item)
    return item


def _entry_key(entry: Mapping[str, object]) -> tuple[str, str]:
    return str(entry["tenant_ref"]), str(entry["stream_ref"])


def canonical_entries(entries: Sequence[Mapping[str, object]]) -> list[dict[str, object]]:
    if not isinstance(entries, Sequence) or isinstance(entries, (str, bytes)):
        raise AntiRollbackError("entries must be a sequence")
    normalized = [validate_entry(entry) for entry in entries]
    normalized.sort(key=_entry_key)
    keys = [_entry_key(entry) for entry in normalized]
    if len(keys) != len(set(keys)):
        raise AntiRollbackError("duplicate tenant/stream snapshot entry")
    return normalized


def _leaf_hash(entry: Mapping[str, object]) -> bytes:
    return sha256(LEAF_DOMAIN + canonical_json(dict(entry))).digest()


def _node_hash(left: bytes, right: bytes) -> bytes:
    if len(left) != 32 or len(right) != 32:
        raise AntiRollbackError("Merkle nodes must be 32-byte hashes")
    return sha256(NODE_DOMAIN + left + right).digest()


def merkle_root(entries: Sequence[Mapping[str, object]]) -> str:
    """Deterministic binary Merkle root; odd final nodes are duplicated."""
    items = canonical_entries(entries)
    if not items:
        return sha256(EMPTY_DOMAIN).hexdigest()
    level = [_leaf_hash(item) for item in items]
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [_node_hash(level[i], level[i + 1])
                 for i in range(0, len(level), 2)]
    return level[0].hex()


def merkle_inclusion_proof(
    entries: Sequence[Mapping[str, object]], *, tenant_ref: str, stream_ref: str
) -> dict[str, object]:
    items = canonical_entries(entries)
    target = (tenant_ref, stream_ref)
    keys = [_entry_key(item) for item in items]
    if target not in keys:
        raise AntiRollbackError("entry is not included in this Merkle tree")
    index = keys.index(target)
    level = [_leaf_hash(item) for item in items]
    proof: list[dict[str, str]] = []
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        sibling_index = index - 1 if index % 2 else index + 1
        proof.append({
            "side": "left" if index % 2 else "right",
            "sha256": level[sibling_index].hex(),
        })
        level = [_node_hash(level[i], level[i + 1])
                 for i in range(0, len(level), 2)]
        index //= 2
    return {"tenant_ref": target[0], "stream_ref": target[1],
            "leaf_sha256": _leaf_hash(items[keys.index(target)]).hex(),
            "proof": proof, "root_sha256": level[0].hex()}


def verify_merkle_inclusion(
    entry: Mapping[str, object], proof: Mapping[str, object], expected_root: str
) -> bool:
    item = validate_entry(entry)
    if not isinstance(proof, Mapping) or set(proof) != {
        "tenant_ref", "stream_ref", "leaf_sha256", "proof", "root_sha256"
    }:
        raise AntiRollbackError("Merkle proof fields mismatch")
    if (proof["tenant_ref"], proof["stream_ref"]) != _entry_key(item):
        raise AntiRollbackError("Merkle proof entry binding mismatch")
    root = _digest(expected_root, "expected_root")
    if proof["root_sha256"] != root:
        return False
    leaf = _leaf_hash(item)
    if proof["leaf_sha256"] != leaf.hex():
        return False
    steps = proof["proof"]
    if not isinstance(steps, list):
        raise AntiRollbackError("Merkle proof path must be a list")
    current = leaf
    for step in steps:
        if not isinstance(step, Mapping) or set(step) != {"side", "sha256"}:
            raise AntiRollbackError("Merkle proof step fields mismatch")
        sibling_hex = _digest(step["sha256"], "proof sibling")
        sibling = bytes.fromhex(sibling_hex)
        if step["side"] == "left":
            current = _node_hash(sibling, current)
        elif step["side"] == "right":
            current = _node_hash(current, sibling)
        else:
            raise AntiRollbackError("Merkle proof side must be left or right")
    return current.hex() == root


def validate_scope(scope: Mapping[str, object]) -> dict[str, object]:
    if not isinstance(scope, Mapping) or set(scope) != _SCOPE_FIELDS:
        raise AntiRollbackError("manifest scope fields mismatch")
    item = dict(scope)
    _identifier(item["scope_id"], "scope_id")
    if not isinstance(item["complete"], bool):
        raise AntiRollbackError("scope.complete must be boolean")
    pairs = item["tenant_streams"]
    if not isinstance(pairs, list):
        raise AntiRollbackError("scope.tenant_streams must be a list")
    normalized = []
    for pair in pairs:
        if not isinstance(pair, Mapping) or set(pair) != {"tenant_ref", "stream_ref"}:
            raise AntiRollbackError("scope tenant_stream entry fields mismatch")
        normalized.append({
            "tenant_ref": _identifier(pair["tenant_ref"], "tenant_ref"),
            "stream_ref": _identifier(pair["stream_ref"], "stream_ref"),
        })
    normalized.sort(key=lambda p: (p["tenant_ref"], p["stream_ref"]))
    keys = [(p["tenant_ref"], p["stream_ref"]) for p in normalized]
    if len(keys) != len(set(keys)):
        raise AntiRollbackError("duplicate scope tenant/stream")
    item["tenant_streams"] = normalized
    canonical_json(item)
    return item


def validate_manifest(manifest: Mapping[str, object]) -> dict[str, object]:
    if not isinstance(manifest, Mapping) or set(manifest) != _MANIFEST_FIELDS:
        raise AntiRollbackError("manifest fields mismatch")
    item = dict(manifest)
    if item["protocol"] != MANIFEST_PROTOCOL:
        raise AntiRollbackError("unsupported anti-rollback manifest protocol")
    for field in ("checkpoint_authority_id", "authority_key_id", "policy_id"):
        _identifier(item[field], field)
    epoch = _positive(item["epoch"], "epoch")
    previous = _digest(item["previous_manifest_sha256"],
                       "previous_manifest_sha256", nullable=True)
    if (epoch == 1) != (previous is None):
        raise AntiRollbackError("manifest predecessor does not match epoch")
    _timestamp(item["created_at"])
    item["scope"] = validate_scope(item["scope"])
    _digest(item["entries_root_sha256"], "entries_root_sha256")
    _positive(item["entry_count"], "entry_count", allow_zero=True)
    _digest(item["witness_membership_digest"], "witness_membership_digest")
    _digest(item["verifier_set_digest"], "verifier_set_digest")
    versions = item["software_protocol_versions"]
    if not isinstance(versions, Mapping) or not versions:
        raise AntiRollbackError("software_protocol_versions must be a non-empty object")
    for key, value in versions.items():
        _identifier(key, "software protocol name")
        _identifier(value, "software protocol version")
    if len(item["scope"]["tenant_streams"]) != item["entry_count"]:
        raise AntiRollbackError("manifest scope count does not match entry_count")
    canonical_json(item)
    return item


def manifest_digest(manifest: Mapping[str, object]) -> str:
    item = validate_manifest(manifest)
    return sha256(MANIFEST_DOMAIN + canonical_json(item)).hexdigest()


def create_manifest(
    *, checkpoint_authority_id: str, authority_key_id: str, epoch: int,
    previous_manifest_sha256: str | None, created_at: str, policy_id: str,
    scope: Mapping[str, object], entries: Sequence[Mapping[str, object]],
    witness_membership_digest: str, verifier_set_digest: str,
    software_protocol_versions: Mapping[str, str],
) -> dict[str, object]:
    normalized = canonical_entries(entries)
    normalized_scope = validate_scope(scope)
    expected_scope = [(p["tenant_ref"], p["stream_ref"]) for p in normalized_scope["tenant_streams"]]
    actual_scope = [_entry_key(item) for item in normalized]
    if expected_scope != actual_scope:
        raise AntiRollbackError("manifest scope does not exactly match snapshot entries")
    manifest = {
        "protocol": MANIFEST_PROTOCOL,
        "checkpoint_authority_id": checkpoint_authority_id,
        "authority_key_id": authority_key_id,
        "epoch": epoch,
        "previous_manifest_sha256": previous_manifest_sha256,
        "created_at": created_at,
        "policy_id": policy_id,
        "scope": dict(scope),
        "entries_root_sha256": merkle_root(normalized),
        "entry_count": len(normalized),
        "witness_membership_digest": witness_membership_digest,
        "verifier_set_digest": verifier_set_digest,
        "software_protocol_versions": dict(software_protocol_versions),
    }
    return validate_manifest(manifest)


def sign_manifest(manifest: Mapping[str, object], signer: AuthoritySigner) -> dict[str, object]:
    item = validate_manifest(manifest)
    if item["authority_key_id"] != signer.key_id:
        raise AntiRollbackAuthenticationError("signer key id does not match manifest")
    signature = signer.sign_digest(bytes.fromhex(manifest_digest(item)))
    if not isinstance(signature, bytes) or len(signature) != 64:
        raise AntiRollbackAuthenticationError("authority signer must return a 64-byte Ed25519 signature")
    return {"manifest": item, "signature_hex": signature.hex(),
            "manifest_sha256": manifest_digest(item)}


def verify_signed_manifest(
    signed: Mapping[str, object], *, trusted_keys: Mapping[str, Mapping[str, bytes]]
) -> dict[str, object]:
    if not isinstance(signed, Mapping) or set(signed) != {
        "manifest", "signature_hex", "manifest_sha256"
    }:
        raise AntiRollbackAuthenticationError("signed manifest fields mismatch")
    item = validate_manifest(signed["manifest"])
    authority = item["checkpoint_authority_id"]
    key_id = item["authority_key_id"]
    if authority not in trusted_keys or key_id not in trusted_keys[authority]:
        raise AntiRollbackAuthenticationError("untrusted authority identity or key version")
    digest = manifest_digest(item)
    if signed["manifest_sha256"] != digest:
        raise AntiRollbackAuthenticationError("manifest digest mismatch")
    signature_hex = signed["signature_hex"]
    if not isinstance(signature_hex, str) or len(signature_hex) != 128:
        raise AntiRollbackAuthenticationError("manifest signature encoding is invalid")
    try:
        signature = bytes.fromhex(signature_hex)
        if signature.hex() != signature_hex:
            raise ValueError("non-canonical signature")
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        Ed25519PublicKey.from_public_bytes(trusted_keys[authority][key_id]).verify(
            signature, bytes.fromhex(digest)
        )
    except (ValueError, TypeError, InvalidSignature) as exc:
        raise AntiRollbackAuthenticationError("manifest signature verification failed") from exc
    return item


def verify_scope_matches_entries(
    scope: Mapping[str, object], entries: Sequence[Mapping[str, object]]
) -> bool:
    normalized_scope = validate_scope(scope)
    normalized_entries = canonical_entries(entries)
    expected = [(p["tenant_ref"], p["stream_ref"])
                for p in normalized_scope["tenant_streams"]]
    actual = [_entry_key(entry) for entry in normalized_entries]
    return expected == actual


@dataclass(frozen=True, slots=True)
class SQLiteVerifierHighWater:
    """Local reference high-water store; not an independent production authority."""
    path: str | Path

    def __post_init__(self) -> None:
        with closing(sqlite3.connect(str(self.path))) as db:
            db.execute("""CREATE TABLE IF NOT EXISTS anti_rollback_high_water (
                singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                epoch INTEGER NOT NULL, manifest_sha256 TEXT NOT NULL,
                previous_manifest_sha256 TEXT, updated_at TEXT NOT NULL)""")
            db.commit()

    def get(self) -> Mapping[str, object] | None:
        with closing(sqlite3.connect(str(self.path))) as db:
            row = db.execute("SELECT epoch, manifest_sha256, previous_manifest_sha256, updated_at "
                             "FROM anti_rollback_high_water WHERE singleton=1").fetchone()
        if row is None:
            return None
        return {"epoch": row[0], "manifest_sha256": row[1],
                "previous_manifest_sha256": row[2], "updated_at": row[3]}

    def accept(self, *, epoch: int, manifest_sha256: str,
               previous_manifest_sha256: str | None) -> str:
        _positive(epoch, "epoch")
        _digest(manifest_sha256, "manifest_sha256")
        _digest(previous_manifest_sha256, "previous_manifest_sha256", nullable=True)
        with closing(sqlite3.connect(str(self.path), timeout=10)) as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT epoch, manifest_sha256 FROM anti_rollback_high_water "
                             "WHERE singleton=1").fetchone()
            if row is None:
                if epoch != 1 or previous_manifest_sha256 is not None:
                    raise AntiRollbackConflictError("high-water genesis must be epoch 1")
            else:
                current_epoch, current_digest = row
                if epoch == current_epoch and manifest_sha256 == current_digest:
                    db.commit()
                    return "already_accepted"
                if epoch == current_epoch:
                    raise AntiRollbackConflictError("same epoch has a different manifest digest")
                if epoch != current_epoch + 1 or previous_manifest_sha256 != current_digest:
                    raise AntiRollbackConflictError("manifest epoch or predecessor is not monotonic")
            db.execute("""INSERT INTO anti_rollback_high_water
                (singleton, epoch, manifest_sha256, previous_manifest_sha256, updated_at)
                VALUES (1, ?, ?, ?, ?)
                ON CONFLICT(singleton) DO UPDATE SET epoch=excluded.epoch,
                manifest_sha256=excluded.manifest_sha256,
                previous_manifest_sha256=excluded.previous_manifest_sha256,
                updated_at=excluded.updated_at""",
                (epoch, manifest_sha256, previous_manifest_sha256,
                 datetime.now().astimezone().isoformat()))
            db.commit()
            return "accepted"


def verify_manifest_entries(
    manifest: Mapping[str, object], entries: Sequence[Mapping[str, object]]
) -> bool:
    """Verify a snapshot's exact declared scope, count, and committed Merkle root."""
    item = validate_manifest(manifest)
    normalized = canonical_entries(entries)
    if len(normalized) != item["entry_count"]:
        return False
    if not verify_scope_matches_entries(item["scope"], normalized):
        return False
    return merkle_root(normalized) == item["entries_root_sha256"]


def classify_recovery(
    *, recovered_entries: Sequence[Mapping[str, object]],
    external_entries: Sequence[Mapping[str, object]],
    manifest_epoch: int, verifier_high_water: Mapping[str, object] | None,
    manifest_sha256: str | None = None,
    manifest_chain_valid: bool = True, inclusion_proof_valid: bool = True,
    authority_available: bool = True,
) -> dict[str, object]:
    if not authority_available:
        return {"classification": "recovery_pending", "affected_streams": []}
    if not inclusion_proof_valid:
        return {"classification": "external_durability_unproven", "affected_streams": []}
    if not manifest_chain_valid:
        return {"classification": "checkpoint_chain_invalid", "affected_streams": []}
    _positive(manifest_epoch, "manifest_epoch")
    if verifier_high_water is not None:
        high_epoch = _positive(verifier_high_water.get("epoch"), "high_water.epoch")
        if manifest_epoch < high_epoch:
            return {"classification": "authority_rollback_suspected", "affected_streams": []}
        if manifest_epoch == high_epoch and verifier_high_water.get("manifest_sha256") is not None:
            if manifest_sha256 is not None and manifest_sha256 != verifier_high_water["manifest_sha256"]:
                return {"classification": "checkpoint_equivocation", "affected_streams": []}
    recovered = {_entry_key(item): validate_entry(item) for item in recovered_entries}
    external = {_entry_key(item): validate_entry(item) for item in external_entries}
    affected = []
    rollback_fields = (
        "anchor_sequence", "witness_sequence", "peer_head_sequence",
        "observation_generation", "unresolved_conflict_count",
    )
    progress_fields = rollback_fields
    digest_fields = (
        ("checkpoint_sha256", "anchor_sequence"),
        ("anchor_receipt_sha256", "anchor_sequence"),
        ("witness_record_sha256", "witness_sequence"),
        ("peer_head_sha256", "peer_head_sequence"),
        ("observation_ledger_sha256", "observation_generation"),
        ("conflict_set_sha256", "unresolved_conflict_count"),
    )
    for key, expected in external.items():
        actual = recovered.get(key)
        if actual is None:
            affected.append({"tenant_ref": key[0], "stream_ref": key[1],
                             "classification": "rollback_detected"})
            continue
        lower = any(actual[field] < expected[field] for field in rollback_fields)
        higher = any(actual[field] > expected[field] for field in progress_fields)
        if lower:
            affected.append({"tenant_ref": key[0], "stream_ref": key[1],
                             "classification": "rollback_detected"})
            continue
        if higher:
            affected.append({"tenant_ref": key[0], "stream_ref": key[1],
                             "classification": "uncheckpointed_progress"})
            continue
        for digest_field, sequence_field in digest_fields:
            if actual[sequence_field] == expected[sequence_field] and actual[digest_field] != expected[digest_field]:
                return {"classification": "checkpoint_equivocation",
                        "affected_streams": [{"tenant_ref": key[0], "stream_ref": key[1]}]}
        if actual["quorum_verified"] != expected["quorum_verified"]:
            return {"classification": "checkpoint_equivocation",
                    "affected_streams": [{"tenant_ref": key[0], "stream_ref": key[1]}]}
    if affected:
        classes = {item["classification"] for item in affected}
        overall = next(iter(classes)) if len(classes) == 1 else "rollback_detected"
        return {"classification": overall, "affected_streams": affected}
    if set(recovered) - set(external):
        return {"classification": "uncheckpointed_progress",
                "affected_streams": [{"tenant_ref": t, "stream_ref": s}
                                     for t, s in sorted(set(recovered) - set(external))]}
    return {"classification": "recovery_consistent", "affected_streams": []}


class SQLitePublicationStore:
    """Local immutable/idempotent publication reference, not WORM storage."""
    def __init__(self, path: str | Path) -> None:
        self.path = str(path)
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("""CREATE TABLE IF NOT EXISTS anti_rollback_publications (
                epoch INTEGER PRIMARY KEY, manifest_sha256 TEXT UNIQUE NOT NULL,
                payload BLOB NOT NULL, idempotency_key TEXT UNIQUE NOT NULL)""")
            db.commit()

    def publish(self, *, manifest_sha256: str, epoch: int, payload: bytes,
                idempotency_key: str) -> Mapping[str, object]:
        _digest(manifest_sha256, "manifest_sha256")
        _positive(epoch, "epoch")
        _identifier(idempotency_key, "idempotency_key")
        if not isinstance(payload, bytes) or not payload:
            raise AntiRollbackError("publication payload must be non-empty bytes")
        with closing(sqlite3.connect(self.path, timeout=10)) as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT manifest_sha256, payload, idempotency_key "
                             "FROM anti_rollback_publications WHERE epoch=?", (epoch,)).fetchone()
            if row is not None:
                if row == (manifest_sha256, payload, idempotency_key):
                    db.commit()
                    return {"status": "already_published", "epoch": epoch,
                            "manifest_sha256": manifest_sha256, "durable": False,
                            "adapter": "local_sqlite_reference"}
                raise AntiRollbackConflictError("publication epoch already contains different evidence")
            db.execute("INSERT INTO anti_rollback_publications VALUES (?, ?, ?, ?)",
                       (epoch, manifest_sha256, payload, idempotency_key))
            db.commit()
        return {"status": "stored", "epoch": epoch, "manifest_sha256": manifest_sha256,
                "durable": False, "adapter": "local_sqlite_reference"}


__all__ = [
    "MANIFEST_PROTOCOL", "MANIFEST_DOMAIN", "LEAF_DOMAIN", "NODE_DOMAIN",
    "EMPTY_DOMAIN", "RECOVERY_CLASSIFICATIONS", "AntiRollbackError",
    "AntiRollbackConflictError", "AntiRollbackAuthenticationError",
    "AuthoritySigner", "AppendOnlyPublicationStore", "VerifierHighWater",
    "validate_entry", "canonical_entries", "merkle_root",
    "merkle_inclusion_proof", "verify_merkle_inclusion", "validate_scope",
    "validate_manifest", "manifest_digest", "create_manifest", "sign_manifest",
    "verify_signed_manifest", "verify_scope_matches_entries", "verify_manifest_entries",
    "SQLiteVerifierHighWater", "SQLitePublicationStore", "classify_recovery",
]
