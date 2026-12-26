"""F7J post-recovery integrity verification and disaster-recovery drill controls.

This module is read-only with respect to recovered data. It verifies evidence
provided by independently deployed trust providers; it does not perform restore.
"""
from __future__ import annotations

import math
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from kee.anti_rollback import (
    AntiRollbackError, canonical_entries, verify_manifest_entries,
    verify_signed_manifest,
)


class RecoveryIntegrityError(ValueError):
    """Integrity evidence is incomplete, contradictory, or invalid."""


class RecoveryIntegrityPending(RecoveryIntegrityError):
    """A required evidence provider is temporarily unavailable."""


class RecoveryIntegrityVerifier:
    """Verify signed checkpoint, restored entries, replicas, shards and audit.

    Callbacks must perform real provider-side cryptographic/policy checks.
    A callback returning True is a provider assertion, not proof that the
    provider is independently deployed or production-secure.
    """

    def __init__(
        self,
        *,
        trusted_authority_keys: Mapping[str, Mapping[str, bytes]],
        verify_replica: Callable[..., bool],
        verify_shard: Callable[..., bool],
        verify_audit_chain: Callable[..., bool],
    ) -> None:
        self.trusted_authority_keys = trusted_authority_keys
        for name, callback in (
            ("verify_replica", verify_replica),
            ("verify_shard", verify_shard),
            ("verify_audit_chain", verify_audit_chain),
        ):
            if not callable(callback):
                raise ValueError(f"{name} must be callable")
        self.verify_replica = verify_replica
        self.verify_shard = verify_shard
        self.verify_audit_chain = verify_audit_chain

    @staticmethod
    def _provider(callback: Callable[..., bool], *, stage: str, **kwargs: Any) -> None:
        try:
            accepted = callback(**kwargs)
        except Exception as exc:
            raise RecoveryIntegrityPending(
                f"{stage} evidence provider unavailable"
            ) from exc
        if accepted is not True:
            raise RecoveryIntegrityError(f"{stage} evidence verification failed")

    @staticmethod
    def _metric(value: object, field: str) -> float:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise RecoveryIntegrityError(f"{field} must be a finite non-negative number")
        result = float(value)
        if not math.isfinite(result) or result < 0:
            raise RecoveryIntegrityError(f"{field} must be a finite non-negative number")
        return result

    def verify(
        self,
        *,
        signed_manifest: Mapping[str, object],
        external_entries: Sequence[Mapping[str, object]],
        recovered_entries: Sequence[Mapping[str, object]],
        required_replica_ids: Sequence[str],
        replica_evidence: Sequence[Mapping[str, object]],
        expected_shard_ids: Sequence[str],
        shard_evidence: Sequence[Mapping[str, object]],
        audit_evidence: Mapping[str, object],
        recovery_receipt: Mapping[str, object],
        rto_seconds: float,
        rpo_seconds: float,
        rto_target_seconds: float,
        rpo_target_seconds: float,
        minimum_replica_quorum: int,
    ) -> dict[str, object]:
        try:
            manifest = verify_signed_manifest(
                signed_manifest, trusted_keys=self.trusted_authority_keys
            )
        except Exception as exc:
            raise RecoveryIntegrityError("checkpoint manifest signature or digest invalid") from exc
        if manifest["scope"]["complete"] is not True:
            raise RecoveryIntegrityError("incomplete manifest scope cannot verify recovery")
        if not verify_manifest_entries(manifest, external_entries):
            raise RecoveryIntegrityError("external entries do not match manifest count, scope or Merkle root")
        if not verify_manifest_entries(manifest, recovered_entries):
            raise RecoveryIntegrityError("recovered entries do not match checkpoint scope, count or Merkle root")
        external = canonical_entries(external_entries)
        recovered = canonical_entries(recovered_entries)
        if external != recovered:
            raise RecoveryIntegrityError("recovered entries differ from externally committed entries")

        if not isinstance(required_replica_ids, Sequence) or isinstance(required_replica_ids, (str, bytes)):
            raise RecoveryIntegrityError("required_replica_ids must be a sequence")
        required = list(required_replica_ids)
        if not required or any(not isinstance(x, str) or not x for x in required):
            raise RecoveryIntegrityError("required replica ids must be non-empty strings")
        if len(required) != len(set(required)):
            raise RecoveryIntegrityError("required replica ids contain duplicates")
        if isinstance(minimum_replica_quorum, bool) or not isinstance(minimum_replica_quorum, int):
            raise RecoveryIntegrityError("minimum_replica_quorum must be an integer")
        if minimum_replica_quorum < 1 or minimum_replica_quorum > len(required):
            raise RecoveryIntegrityError("minimum_replica_quorum is outside replica membership")
        if not isinstance(replica_evidence, Sequence) or isinstance(replica_evidence, (str, bytes)):
            raise RecoveryIntegrityError("replica_evidence must be a sequence")
        by_replica: dict[str, Mapping[str, object]] = {}
        for item in replica_evidence:
            if not isinstance(item, Mapping):
                raise RecoveryIntegrityError("replica evidence entries must be objects")
            replica_id = item.get("replica_id")
            if not isinstance(replica_id, str) or replica_id not in required:
                raise RecoveryIntegrityError("unknown or malformed replica identity")
            if replica_id in by_replica:
                raise RecoveryIntegrityError("duplicate replica evidence")
            by_replica[replica_id] = item
        if len(by_replica) < minimum_replica_quorum:
            raise RecoveryIntegrityError("independent replica quorum not met")
        accepted_replicas = []
        for replica_id in required:
            evidence = by_replica.get(replica_id)
            if evidence is None:
                continue
            if evidence.get("manifest_sha256") != signed_manifest.get("manifest_sha256"):
                raise RecoveryIntegrityError("replica manifest digest mismatch")
            if evidence.get("entries_root_sha256") != manifest["entries_root_sha256"]:
                raise RecoveryIntegrityError("replica Merkle root mismatch")
            if evidence.get("observed_epoch") != manifest["epoch"]:
                raise RecoveryIntegrityError("stale replica epoch does not match checkpoint")
            self._provider(self.verify_replica, stage="replica",
                           replica_id=replica_id, evidence=evidence, manifest=manifest)
            accepted_replicas.append(replica_id)
        if len(accepted_replicas) < minimum_replica_quorum:
            raise RecoveryIntegrityError("independent replica quorum not met")

        if not isinstance(expected_shard_ids, Sequence) or isinstance(expected_shard_ids, (str, bytes)):
            raise RecoveryIntegrityError("expected_shard_ids must be a sequence")
        expected_shards = list(expected_shard_ids)
        if any(not isinstance(x, str) or not x for x in expected_shards):
            raise RecoveryIntegrityError("expected shard ids must be non-empty strings")
        if len(expected_shards) != len(set(expected_shards)):
            raise RecoveryIntegrityError("expected shard ids contain duplicates")
        if not isinstance(shard_evidence, Sequence) or isinstance(shard_evidence, (str, bytes)):
            raise RecoveryIntegrityError("shard_evidence must be a sequence")
        shards: dict[str, Mapping[str, object]] = {}
        for item in shard_evidence:
            if not isinstance(item, Mapping) or not isinstance(item.get("shard_id"), str):
                raise RecoveryIntegrityError("malformed shard evidence")
            shard_id = item["shard_id"]
            if shard_id in shards:
                raise RecoveryIntegrityError("duplicate shard evidence")
            shards[shard_id] = item
        if set(shards) != set(expected_shards):
            raise RecoveryIntegrityError("shard evidence does not exactly cover expected inventory")
        for shard_id in expected_shards:
            evidence = shards[shard_id]
            if evidence.get("present") is not True:
                raise RecoveryIntegrityError(f"required shard missing: {shard_id}")
            if evidence.get("sha256") is None:
                raise RecoveryIntegrityError(f"required shard digest missing: {shard_id}")
            self._provider(self.verify_shard, stage="shard",
                           shard_id=shard_id, evidence=evidence, manifest=manifest)

        if not isinstance(audit_evidence, Mapping):
            raise RecoveryIntegrityError("audit_evidence must be an object")
        self._provider(self.verify_audit_chain, stage="audit chain",
                       evidence=audit_evidence, recovery_receipt=recovery_receipt,
                       manifest=manifest)
        if not isinstance(recovery_receipt, Mapping):
            raise RecoveryIntegrityError("recovery_receipt must be an object")
        if recovery_receipt.get("status") != "completed":
            raise RecoveryIntegrityError("recovery execution receipt is not completed")
        if recovery_receipt.get("checkpoint_manifest_sha256") != signed_manifest.get("manifest_sha256"):
            raise RecoveryIntegrityError("recovery receipt is not bound to the verified checkpoint")
        if not isinstance(recovery_receipt.get("post_state_digest"), str) or not recovery_receipt["post_state_digest"]:
            raise RecoveryIntegrityError("recovery receipt is missing the verified post-state digest")

        rto = self._metric(rto_seconds, "rto_seconds")
        rpo = self._metric(rpo_seconds, "rpo_seconds")
        rto_target = self._metric(rto_target_seconds, "rto_target_seconds")
        rpo_target = self._metric(rpo_target_seconds, "rpo_target_seconds")
        rto_breached, rpo_breached = rto > rto_target, rpo > rpo_target
        return {
            "protocol": "kee.anchor.recovery.integrity.v1",
            "manifest_sha256": signed_manifest["manifest_sha256"],
            "manifest_epoch": manifest["epoch"],
            "integrity_status": "verified",
            "replicas_verified": accepted_replicas,
            "replicas_missing": sorted(set(required) - set(accepted_replicas)),
            "replica_quorum": minimum_replica_quorum,
            "shards_verified": expected_shards,
            "audit_chain_verified": True,
            "rto_seconds": rto, "rto_target_seconds": rto_target,
            "rpo_seconds": rpo, "rpo_target_seconds": rpo_target,
            "rto_breached": rto_breached, "rpo_breached": rpo_breached,
            "drill_status": "completed",
            "operational_slo_status": "breached" if rto_breached or rpo_breached else "met",
            "requires_operator_review": rto_breached or rpo_breached,
            "persistent_state_mutated": False,
        }


_DRILL_TRANSITIONS = {
    ("prepared", "start"): "executing",
    ("prepared", "abort"): "failed",
    ("executing", "begin_verification"): "verifying",
    ("executing", "ambiguous_outcome"): "unknown",
    ("executing", "execution_failed"): "failed",
    ("verifying", "verification_passed"): "completed",
    ("verifying", "verification_failed"): "failed",
    ("verifying", "integrity_conflict"): "quarantined",
    ("unknown", "quarantine"): "quarantined",
    ("failed", "quarantine"): "quarantined",
    ("unknown", "operator_reconcile"): "verifying",
}


def transition_drill_state(
    current_state: str, event: str, *, operator_approved: bool = False
) -> str:
    """Apply one explicit drill transition; unknown outcomes require an operator."""
    key = (current_state, event)
    if key not in _DRILL_TRANSITIONS:
        raise RecoveryIntegrityError("illegal disaster-recovery drill state transition")
    if current_state == "unknown" and event == "operator_reconcile" and operator_approved is not True:
        raise RecoveryIntegrityError("unknown outcome requires explicit operator approval")
    return _DRILL_TRANSITIONS[key]


__all__ = [
    "RecoveryIntegrityError", "RecoveryIntegrityPending",
    "RecoveryIntegrityVerifier", "transition_drill_state",
]
