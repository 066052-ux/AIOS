"""F7D external transparency-log publication receipt verification.

The log tree below follows RFC 6962 hashing (0x00 leaf, 0x01 node).
It is deliberately separate from the KEE snapshot Merkle tree in anti_rollback.
This module verifies externally supplied evidence; it does not operate a log.
"""
from __future__ import annotations

from datetime import datetime, timezone
from hashlib import sha256
from typing import Mapping, Sequence

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from kee.anchor_protocol import canonical_json
from kee.transparency_keys import TransparencyLogKeyError, TransparencyLogKeyRegistry

RECEIPT_PROTOCOL = "kee.anchor.transparency.publication_receipt.v1"
RECEIPT_DOMAIN = b"KEE:ANCHOR:TRANSPARENCY:PUBLICATION_RECEIPT:V1\0"
LOG_LEAF_DOMAIN = b"KEE:ANCHOR:TRANSPARENCY:LOG:LEAF:V1\0"
_FIELDS = frozenset({
    "protocol", "log_id", "manifest_sha256", "epoch", "leaf_index",
    "tree_size", "tree_root_sha256", "issued_at", "log_key_id",
    "inclusion_proof", "signature",
})


class TransparencyLogError(ValueError):
    """Malformed or unverifiable external transparency-log evidence."""


class TransparencyLogConflictError(TransparencyLogError):
    """A signed tree head conflicts with a previously pinned tree head."""


def _digest(value: object, field: str) -> bytes:
    if (not isinstance(value, str) or len(value) != 64
            or any(c not in "0123456789abcdef" for c in value)):
        raise TransparencyLogError(f"{field} must be lowercase SHA-256 hex")
    return bytes.fromhex(value)


def _positive(value: object, field: str, *, zero: bool = False) -> int:
    minimum = 0 if zero else 1
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise TransparencyLogError(f"{field} must be an integer >= {minimum}")
    return value


def _identifier(value: object, field: str) -> str:
    if (not isinstance(value, str) or not value.strip() or len(value) > 256
            or any(ord(c) < 32 or ord(c) == 127 for c in value)):
        raise TransparencyLogError(f"{field} must be a valid identifier")
    value.encode("utf-8", errors="strict")
    return value


def log_leaf_hash(leaf: Mapping[str, object]) -> bytes:
    """Hash a canonical publication leaf using a log-specific domain."""
    expected = {"protocol", "log_id", "manifest_sha256", "epoch"}
    if not isinstance(leaf, Mapping) or set(leaf) != expected:
        raise TransparencyLogError("publication leaf has an invalid schema")
    if leaf["protocol"] != RECEIPT_PROTOCOL:
        raise TransparencyLogError("publication leaf protocol mismatch")
    _identifier(leaf["log_id"], "log_id")
    _digest(leaf["manifest_sha256"], "manifest_sha256")
    _positive(leaf["epoch"], "epoch")
    return sha256(b"\x00" + LOG_LEAF_DOMAIN + canonical_json(dict(leaf))).digest()


def _node_hash(left: bytes, right: bytes) -> bytes:
    if len(left) != 32 or len(right) != 32:
        raise TransparencyLogError("Merkle node hashes must be 32 bytes")
    return sha256(b"\x01" + left + right).digest()


def verify_inclusion_proof(leaf_hash: bytes, leaf_index: int, tree_size: int,
                           proof: Sequence[str], root_hash: str) -> bool:
    """Verify an RFC 6962-style inclusion path; proof items are lowercase hex."""
    if not isinstance(leaf_hash, bytes) or len(leaf_hash) != 32:
        raise TransparencyLogError("leaf_hash must be 32 bytes")
    _positive(leaf_index, "leaf_index", zero=True)
    _positive(tree_size, "tree_size")
    if leaf_index >= tree_size:
        raise TransparencyLogError("leaf_index must be smaller than tree_size")
    expected_root = _digest(root_hash, "tree_root_sha256")
    if not isinstance(proof, Sequence) or isinstance(proof, (str, bytes)):
        raise TransparencyLogError("inclusion_proof must be a sequence")
    path = [_digest(item, "inclusion_proof item") for item in proof]
    fn, sn, calculated = leaf_index, tree_size - 1, leaf_hash
    for sibling in path:
        if sn == 0:
            raise TransparencyLogError("inclusion proof has excess nodes")
        if (fn & 1) == 1 or fn == sn:
            calculated = _node_hash(sibling, calculated)
            while (fn & 1) == 0 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            calculated = _node_hash(calculated, sibling)
        fn >>= 1
        sn >>= 1
    if sn != 0:
        return False
    return calculated == expected_root


def verify_consistency_proof(old_size: int, new_size: int, old_root: str,
                             new_root: str, proof: Sequence[str]) -> bool:
    """Verify an RFC 6962 Merkle consistency proof between two tree heads."""
    _positive(old_size, "old_size", zero=True)
    _positive(new_size, "new_size", zero=True)
    old_hash = _digest(old_root, "old_root")
    new_hash = _digest(new_root, "new_root")
    if not isinstance(proof, Sequence) or isinstance(proof, (str, bytes)):
        raise TransparencyLogError("consistency proof must be a sequence")
    if old_size > new_size:
        raise TransparencyLogConflictError("tree size rollback detected")
    if old_size == 0:
        return len(proof) == 0
    if old_size == new_size:
        if len(proof) != 0:
            raise TransparencyLogError("equal-size consistency proof must be empty")
        if old_hash != new_hash:
            raise TransparencyLogConflictError("same-size tree-head equivocation detected")
        return True
    nodes = [_digest(item, "consistency proof item") for item in proof]
    if not nodes:
        return False

    fn, sn = old_size - 1, new_size - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    if fn == 0:
        first = old_hash
        second = old_hash
        index = 0
    else:
        first = nodes[0]
        second = nodes[0]
        index = 1
    while index < len(nodes):
        if sn == 0:
            raise TransparencyLogError("consistency proof has excess nodes")
        item = nodes[index]
        if (fn & 1) == 1 or fn == sn:
            first = _node_hash(item, first)
            second = _node_hash(item, second)
            while (fn & 1) == 0 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            second = _node_hash(second, item)
        fn >>= 1
        sn >>= 1
        index += 1
    if sn != 0:
        return False
    return first == old_hash and second == new_hash


def _receipt_payload(receipt: Mapping[str, object]) -> dict[str, object]:
    if not isinstance(receipt, Mapping) or set(receipt) != _FIELDS:
        raise TransparencyLogError("publication receipt has an invalid schema")
    if receipt["protocol"] != RECEIPT_PROTOCOL:
        raise TransparencyLogError("publication receipt protocol mismatch")
    _identifier(receipt["log_id"], "log_id")
    _digest(receipt["manifest_sha256"], "manifest_sha256")
    _positive(receipt["epoch"], "epoch")
    _positive(receipt["leaf_index"], "leaf_index", zero=True)
    _positive(receipt["tree_size"], "tree_size")
    _digest(receipt["tree_root_sha256"], "tree_root_sha256")
    _identifier(receipt["log_key_id"], "log_key_id")
    issued = receipt["issued_at"]
    if not isinstance(issued, str) or not issued.endswith("Z"):
        raise TransparencyLogError("issued_at must be a valid UTC timestamp ending in Z")
    try:
        parsed_issued = datetime.fromisoformat(issued[:-1] + "+00:00")
    except ValueError as exc:
        raise TransparencyLogError("issued_at must be a valid ISO-8601 UTC timestamp") from exc
    if parsed_issued.tzinfo is None or parsed_issued.utcoffset() != timezone.utc.utcoffset(parsed_issued):
        raise TransparencyLogError("issued_at must be a UTC timestamp")
    if receipt["leaf_index"] >= receipt["tree_size"]:
        raise TransparencyLogError("leaf_index must be smaller than tree_size")
    proof = receipt["inclusion_proof"]
    if not isinstance(proof, list):
        raise TransparencyLogError("inclusion_proof must be a list")
    for item in proof:
        _digest(item, "inclusion_proof item")
    signature = receipt["signature"]
    if not isinstance(signature, str) or len(signature) != 128:
        raise TransparencyLogError("signature must be 64-byte lowercase hex")
    try:
        raw_signature = bytes.fromhex(signature)
    except ValueError as exc:
        raise TransparencyLogError("signature must be hexadecimal") from exc
    if signature != raw_signature.hex():
        raise TransparencyLogError("signature must be lowercase hex")
    return {key: value for key, value in receipt.items() if key != "signature"}


def publication_receipt_digest(receipt: Mapping[str, object]) -> bytes:
    payload = _receipt_payload(receipt)
    # The signature field is excluded from the signed canonical envelope.
    return sha256(RECEIPT_DOMAIN + canonical_json(payload)).digest()


def verify_publication_receipt(
    receipt: Mapping[str, object], *,
    expected_log_id: str,
    expected_manifest_sha256: str,
    expected_epoch: int,
    trusted_log_keys: Mapping[str, Mapping[str, bytes]] | None = None,
    trusted_key_registry: TransparencyLogKeyRegistry | None = None,
) -> Mapping[str, object]:
    """Verify pinned log identity, receipt signature, binding and inclusion proof."""
    payload = _receipt_payload(receipt)
    _identifier(expected_log_id, "expected_log_id")
    _digest(expected_manifest_sha256, "expected_manifest_sha256")
    _positive(expected_epoch, "expected_epoch")
    if payload["log_id"] != expected_log_id:
        raise TransparencyLogError("unexpected transparency log identity")
    if payload["manifest_sha256"] != expected_manifest_sha256:
        raise TransparencyLogError("receipt manifest digest mismatch")
    if payload["epoch"] != expected_epoch:
        raise TransparencyLogError("receipt epoch mismatch")
    if (trusted_log_keys is None) == (trusted_key_registry is None):
        raise TransparencyLogError(
            "provide exactly one of trusted_log_keys or trusted_key_registry"
        )
    if trusted_key_registry is not None:
        try:
            public_key = trusted_key_registry.resolve(
                log_id=payload["log_id"], key_id=payload["log_key_id"],
                issued_at=payload["issued_at"],
            )
        except TransparencyLogKeyError as exc:
            raise TransparencyLogError(str(exc)) from exc
    else:
        try:
            public_key = trusted_log_keys[payload["log_id"]][payload["log_key_id"]]
        except (KeyError, TypeError) as exc:
            raise TransparencyLogError("transparency log key is not pinned") from exc
    if not isinstance(public_key, bytes) or len(public_key) != 32:
        raise TransparencyLogError("pinned Ed25519 public key must be 32 bytes")
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(
            bytes.fromhex(receipt["signature"]), publication_receipt_digest(receipt)
        )
    except (InvalidSignature, ValueError) as exc:
        raise TransparencyLogError("publication receipt signature is invalid") from exc
    leaf = {
        "protocol": RECEIPT_PROTOCOL,
        "log_id": payload["log_id"],
        "manifest_sha256": payload["manifest_sha256"],
        "epoch": payload["epoch"],
    }
    if not verify_inclusion_proof(
        log_leaf_hash(leaf), payload["leaf_index"], payload["tree_size"],
        payload["inclusion_proof"], payload["tree_root_sha256"],
    ):
        raise TransparencyLogError("publication receipt inclusion proof is invalid")
    return dict(payload)


__all__ = [
    "RECEIPT_PROTOCOL", "TransparencyLogError", "TransparencyLogConflictError",
    "log_leaf_hash", "verify_inclusion_proof", "verify_consistency_proof",
    "publication_receipt_digest", "verify_publication_receipt",
]
