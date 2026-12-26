"""F7G deterministic, read-only conflict diagnosis and recovery policy.

Inputs must already be authenticated/verified by F7F or trusted deployment
adapters. This module diagnoses; it never executes a recovery action.
"""
from __future__ import annotations

from collections import defaultdict
from datetime import datetime
from typing import Mapping, Sequence


class ConflictDiagnosisError(ValueError):
    """Input evidence is malformed or not marked as verified."""


_ACTIONS = {
    "rollback": ("restore_from_external_checkpoint", "high"),
    "fork": ("quarantine_node", "high"),
    "key_revoked": ("rotate_or_revalidate_key", "high"),
    "key_unknown": ("manual_review", "low"),
    "key_expired": ("rotate_or_revalidate_key", "medium"),
    "network_partition": ("wait_and_reconcile", "medium"),
    "stale_observation": ("wait_and_reconcile", "low"),
    "unanchored_progress": ("replay_unanchored_outbox", "medium"),
    "missing_evidence": ("manual_review", "low"),
    "provider_unavailable": ("wait_and_reconcile", "low"),
    "conflict": ("manual_review", "low"),
}


def _parse_time(value: object, field: str) -> datetime:
    if not isinstance(value, str):
        raise ConflictDiagnosisError(f"{field} must be an ISO-8601 timestamp")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ConflictDiagnosisError(f"{field} is invalid") from exc
    if parsed.tzinfo is None:
        raise ConflictDiagnosisError(f"{field} must include a timezone")
    return parsed


def _entry_map(entries: Sequence[Mapping[str, object]], field: str):
    if not isinstance(entries, Sequence) or isinstance(entries, (str, bytes)):
        raise ConflictDiagnosisError(f"{field} must be a sequence")
    result = {}
    for item in entries:
        if not isinstance(item, Mapping):
            raise ConflictDiagnosisError(f"{field} entries must be objects")
        tenant, stream = item.get("tenant_ref"), item.get("stream_ref")
        if not isinstance(tenant, str) or not tenant or not isinstance(stream, str) or not stream:
            raise ConflictDiagnosisError(f"{field} entry scope is invalid")
        key = (tenant, stream)
        if key in result:
            raise ConflictDiagnosisError(f"{field} contains duplicate stream scope")
        for name in ("anchor_sequence", "witness_sequence", "peer_head_sequence"):
            value = item.get(name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ConflictDiagnosisError(f"{field}.{name} must be a non-negative integer")
        result[key] = item
    return result


def diagnose_conflicts(
    *,
    recovery_decision: Mapping[str, object],
    external_entries: Sequence[Mapping[str, object]],
    recovered_entries: Sequence[Mapping[str, object]],
    peer_observations: Sequence[Mapping[str, object]],
    key_statuses: Mapping[str, Mapping[str, str]],
    network_observations: Mapping[str, object],
    outbox_states: Mapping[str, Mapping[str, str]],
    now: str,
    max_observation_age_seconds: int = 300,
) -> dict[str, object]:
    """Return an auditable diagnosis and proposed action; performs no mutation."""
    if not isinstance(recovery_decision, Mapping):
        raise ConflictDiagnosisError("recovery_decision must be an object")
    if not isinstance(network_observations, Mapping):
        raise ConflictDiagnosisError("network_observations must be an object")
    if not isinstance(key_statuses, Mapping) or not isinstance(outbox_states, Mapping):
        raise ConflictDiagnosisError("key_statuses and outbox_states must be mappings")
    if recovery_decision.get("protocol") != "kee.anchor.recovery.decision.v1":
        raise ConflictDiagnosisError("F7F recovery decision protocol required")
    if recovery_decision.get("persistent_state_mutated") is not False:
        raise ConflictDiagnosisError("F7F decision must attest read-only verification")
    if recovery_decision.get("safe_to_restore") not in (True, False):
        raise ConflictDiagnosisError("F7F safe_to_restore flag is required")
    if isinstance(max_observation_age_seconds, bool) or not isinstance(max_observation_age_seconds, int) or max_observation_age_seconds <= 0:
        raise ConflictDiagnosisError("max_observation_age_seconds must be positive")
    now_dt = _parse_time(now, "now")
    external = _entry_map(external_entries, "external_entries")
    recovered = _entry_map(recovered_entries, "recovered_entries")
    observations = defaultdict(list)
    findings = []

    for obs in peer_observations:
        if not isinstance(obs, Mapping) or obs.get("evidence_verified") is not True:
            raise ConflictDiagnosisError("peer observations must be pre-verified")
        tenant, stream, peer = obs.get("tenant_ref"), obs.get("stream_ref"), obs.get("peer_id")
        if not all(isinstance(v, str) and v for v in (tenant, stream, peer)):
            raise ConflictDiagnosisError("peer observation scope and peer_id are required")
        seq, digest = obs.get("sequence"), obs.get("digest")
        if isinstance(seq, bool) or not isinstance(seq, int) or seq < 0:
            raise ConflictDiagnosisError("peer sequence must be non-negative")
        if not isinstance(digest, str) or not digest:
            raise ConflictDiagnosisError("peer digest is required")
        seen = _parse_time(obs.get("observed_at"), "peer observed_at")
        age = (now_dt - seen).total_seconds()
        if age < 0 or age > max_observation_age_seconds:
            findings.append({"type": "stale_observation", "scope": [tenant, stream],
                             "peer_id": peer, "age_seconds": age,
                             "evidence_refs": list(obs.get("evidence_refs", []))})
            continue
        observations[(tenant, stream)].append((seq, digest, peer, obs))

    for scope, peers in observations.items():
        by_seq = defaultdict(set)
        for seq, digest, _, _ in peers:
            by_seq[seq].add(digest)
        if any(len(digests) > 1 for digests in by_seq.values()):
            findings.append({"type": "fork", "scope": list(scope),
                             "reason_code": "same_sequence_different_digest",
                             "evidence_refs": [ref for *_, item in peers
                                                for ref in item.get("evidence_refs", [])]})

    scopes = set(external) | set(recovered)
    for scope in sorted(scopes):
        ext, local = external.get(scope), recovered.get(scope)
        scope_list = list(scope)
        if ext is None or local is None:
            findings.append({"type": "missing_evidence", "scope": scope_list,
                             "reason_code": "checkpoint_or_recovered_stream_missing",
                             "evidence_refs": []})
            continue
        if local["anchor_sequence"] < ext["anchor_sequence"]:
            findings.append({"type": "rollback", "scope": scope_list,
                             "reason_code": "local_anchor_below_verified_checkpoint",
                             "evidence_refs": [recovery_decision.get("manifest_sha256", "f7f-manifest")]})
        elif local["anchor_sequence"] > ext["anchor_sequence"]:
            findings.append({"type": "unanchored_progress", "scope": scope_list,
                             "reason_code": "local_anchor_ahead_of_external_checkpoint",
                             "evidence_refs": ["anchor_outbox"]})
        for peer_seq, peer_digest, peer_id, obs in observations.get(scope, []):
            if peer_seq == ext["peer_head_sequence"] and peer_digest != ext["peer_head_sha256"]:
                findings.append({"type": "fork", "scope": scope_list,
                                 "peer_id": peer_id,
                                 "reason_code": "peer_conflicts_with_checkpoint_at_same_sequence",
                                 "evidence_refs": list(obs.get("evidence_refs", []))})
            elif peer_seq < ext["peer_head_sequence"]:
                findings.append({"type": "stale_observation", "scope": scope_list,
                                 "peer_id": peer_id,
                                 "reason_code": "peer_head_behind_checkpoint",
                                 "evidence_refs": list(obs.get("evidence_refs", []))})
            elif peer_seq > ext["peer_head_sequence"]:
                findings.append({"type": "unanchored_progress", "scope": scope_list,
                                 "peer_id": peer_id,
                                 "reason_code": "peer_head_ahead_of_external_checkpoint",
                                 "evidence_refs": list(obs.get("evidence_refs", []))})

    for tenant, streams in key_statuses.items():
        if not isinstance(streams, Mapping):
            raise ConflictDiagnosisError("key_statuses must be nested mappings")
        for stream, status in streams.items():
            if not isinstance(status, str) or status not in {"valid", "unknown", "revoked", "expired"}:
                raise ConflictDiagnosisError("key status must be valid/unknown/revoked/expired")
            if status != "valid":
                findings.append({"type": "key_" + status, "scope": [tenant, stream],
                                 "reason_code": "signing_key_" + status,
                                 "evidence_refs": ["key_registry"]})

    network_state = network_observations.get("state", "unknown")
    if network_state not in {"healthy", "partitioned", "degraded", "unknown"}:
        raise ConflictDiagnosisError("network state is invalid")
    if network_state == "partitioned":
        findings.append({"type": "network_partition", "scope": None,
                         "reason_code": "network_partition_reported",
                         "evidence_refs": list(network_observations.get("evidence_refs", []))})

    outbox_types = {"local_committed_unanchored", "anchor_pending", "anchored", "anchor_conflict"}
    for tenant, streams in outbox_states.items():
        if not isinstance(streams, Mapping):
            raise ConflictDiagnosisError("outbox_states must be nested mappings")
        for stream, state in streams.items():
            if state not in outbox_types:
                raise ConflictDiagnosisError("unknown anchor outbox state")
            if state in {"local_committed_unanchored", "anchor_pending"}:
                findings.append({"type": "unanchored_progress", "scope": [tenant, stream],
                                 "reason_code": "outbox_" + state,
                                 "evidence_refs": ["anchor_outbox"]})
            elif state == "anchor_conflict":
                findings.append({"type": "conflict", "scope": [tenant, stream],
                                 "reason_code": "outbox_anchor_conflict",
                                 "evidence_refs": ["anchor_outbox"]})

    prior_class = recovery_decision.get("classification")
    if prior_class not in {"recovery_consistent", "rollback_detected",
                           "checkpoint_equivocation", "uncheckpointed_progress",
                           "authority_rollback_suspected", "checkpoint_chain_invalid",
                           "external_durability_unproven", "recovery_pending"}:
        raise ConflictDiagnosisError("unknown F7F recovery classification")
    if prior_class != "recovery_consistent":
        mapped = {
            "rollback_detected": "rollback",
            "checkpoint_equivocation": "fork",
            "uncheckpointed_progress": "unanchored_progress",
            "authority_rollback_suspected": "rollback",
            "checkpoint_chain_invalid": "missing_evidence",
            "external_durability_unproven": "missing_evidence",
            "recovery_pending": "provider_unavailable",
        }[prior_class]
        findings.append({"type": mapped, "scope": None,
                         "reason_code": "f7f_" + prior_class,
                         "evidence_refs": [recovery_decision.get("manifest_sha256", "f7f-decision")]})

    priority = ["key_revoked", "fork", "rollback", "key_unknown", "key_expired",
                "conflict", "missing_evidence", "provider_unavailable",
                "network_partition", "stale_observation", "unanchored_progress"]
    selected = next((kind for kind in priority if any(f["type"] == kind for f in findings)), None)
    if selected is None:
        selected = "conflict" if recovery_decision.get("safe_to_restore") is not True else "none"
    if selected == "none":
        action, confidence = "no_recovery_action", "high"
    else:
        action, confidence = _ACTIONS[selected]
    if network_state in {"partitioned", "degraded", "unknown"} and selected in {"rollback", "fork"}:
        # A network outage cannot downgrade cryptographically established rollback/fork,
        # but it does require independent operator review before acting.
        confidence = "medium"
    return {
        "protocol": "kee.anchor.conflict_diagnosis.v1",
        "diagnosis": selected,
        "findings": findings,
        "recommended_action": action,
        "confidence": confidence,
        "network_state": network_state,
        "requires_operator_approval": action != "no_recovery_action",
        "execution_performed": False,
        "source_recovery_classification": prior_class,
    }


__all__ = ["ConflictDiagnosisError", "diagnose_conflicts"]
