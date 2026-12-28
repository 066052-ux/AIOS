"""End-to-end certificate exchange over signed witness sync envelopes.

The module is transport-neutral. It creates durable outbound requests, builds
bounded responses from verified ledger history, and applies responses one
certificate at a time through the existing policy-aware witness ledger.
"""
from __future__ import annotations

from typing import Mapping

from kee.snapshot_witness_ledger import (
    SnapshotWitnessLedgerError,
    SQLiteSnapshotWitnessLedger,
)
from kee.verifier_snapshot_witness import SnapshotWitnessPolicy
from kee.snapshot_witness_sync import (
    MAX_SYNC_CERTIFICATES,
    SnapshotWitnessNodeSigner,
    SnapshotWitnessSyncError,
    create_sync_message,
    verify_sync_message,
)
from kee.snapshot_witness_replay import (
    SnapshotWitnessReplayError,
    SQLiteSnapshotWitnessReplayStore,
)


class SnapshotWitnessSyncRuntimeError(ValueError):
    """Invalid sync request, response, or certificate sequence."""


def _history_head(
    ledger: SQLiteSnapshotWitnessLedger, scope_id: str, policy: SnapshotWitnessPolicy,
    historical_policies: Mapping[str, SnapshotWitnessPolicy] | None,
) -> tuple[int, str | None, tuple[dict[str, object], ...]]:
    history = ledger.get_history(
        scope_id, policy=policy, historical_policies=historical_policies
    )
    if not history:
        return 0, None, history
    return int(history[-1]["generation"]), str(history[-1]["certificate_sha256"]), history


def create_sync_request(
    *, signer: SnapshotWitnessNodeSigner, peer_node_id: str,
    cluster_id: str, scope_id: str, ledger: SQLiteSnapshotWitnessLedger,
    policy: SnapshotWitnessPolicy,
    replay_store: SQLiteSnapshotWitnessReplayStore,
    issued_at: str, expires_at: str,
    historical_policies: Mapping[str, SnapshotWitnessPolicy] | None = None,
) -> dict[str, object]:
    """Create and durably register a request before the caller transmits it."""
    generation, certificate_hash, _ = _history_head(
        ledger, scope_id, policy, historical_policies
    )
    message = create_sync_message(
        message_type="sync_request", cluster_id=cluster_id, scope_id=scope_id,
        recipient_node_id=peer_node_id, signer=signer, issued_at=issued_at,
        payload={
            "known_generation": generation,
            "known_certificate_sha256": certificate_hash,
        },
    )
    replay_store.register_pending_request(
        request_id=message["statement"]["message_id"],
        peer_node_id=peer_node_id, cluster_id=cluster_id, scope_id=scope_id,
        created_at=issued_at, expires_at=expires_at,
        known_generation=generation, known_certificate_sha256=certificate_hash,
    )
    return message


def build_sync_response(
    *, signed_request: Mapping[str, object],
    trusted_node_keys: Mapping[str, bytes],
    local_node_id: str, signer: SnapshotWitnessNodeSigner,
    cluster_id: str, scope_id: str,
    ledger: SQLiteSnapshotWitnessLedger, policy: SnapshotWitnessPolicy,
    issued_at: str,
    historical_policies: Mapping[str, SnapshotWitnessPolicy] | None = None,
) -> dict[str, object]:
    """Build a signed bounded response from the verified local ledger history."""
    try:
        request = verify_sync_message(
            signed_request, trusted_node_keys=trusted_node_keys,
            expected_cluster_id=cluster_id, expected_scope_id=scope_id,
            expected_recipient_node_id=local_node_id,
        )
    except SnapshotWitnessSyncError as exc:
        raise SnapshotWitnessSyncRuntimeError(f"sync request authentication failed: {exc}") from exc
    if request["message_type"] != "sync_request":
        raise SnapshotWitnessSyncRuntimeError("only sync_request messages can be answered")
    payload = request["payload"]
    known_generation = payload["known_generation"]
    known_hash = payload["known_certificate_sha256"]
    current_generation, _, history = _history_head(
        ledger, scope_id, policy, historical_policies
    )
    if known_generation > current_generation:
        raise SnapshotWitnessSyncRuntimeError("requester generation is ahead of responder")
    if known_generation == 0:
        if known_hash is not None:
            raise SnapshotWitnessSyncRuntimeError("generation zero must have a null certificate hash")
    elif history[known_generation - 1]["certificate_sha256"] != known_hash:
        raise SnapshotWitnessSyncRuntimeError(
            "requester certificate head does not match responder history"
        )

    batch = history[known_generation:known_generation + MAX_SYNC_CERTIFICATES]

    # A certificate-count bound alone does not guarantee that the canonical
    # envelope fits the protocol byte limit. Find the largest prefix that
    # fits both bounds, preserving forward progress when certificates vary
    # significantly in size.
    low, high = 0, len(batch)
    best_message: dict[str, object] | None = None
    best_count = -1
    while low <= high:
        count = (low + high) // 2
        certificates = [
            {
                "generation": item["generation"],
                "certificate_sha256": item["certificate_sha256"],
                "accepted_at": item["accepted_at"],
                "certificate": item["certificate"],
            }
            for item in batch[:count]
        ]
        try:
            candidate = create_sync_message(
                message_type="sync_response", cluster_id=cluster_id, scope_id=scope_id,
                recipient_node_id=request["sender_node_id"], signer=signer,
                issued_at=issued_at, request_id=request["message_id"],
                payload={
                    "from_generation": known_generation,
                    "to_generation": known_generation + count,
                    "certificates": certificates,
                },
            )
        except SnapshotWitnessSyncError as exc:
            if "sync message exceeds maximum encoded size" not in str(exc):
                raise SnapshotWitnessSyncRuntimeError(
                    f"could not build sync response: {exc}"
                ) from exc
            high = count - 1
        else:
            best_message = candidate
            best_count = count
            low = count + 1

    if best_message is None or (batch and best_count == 0):
        raise SnapshotWitnessSyncRuntimeError(
            "a single certificate exceeds the maximum sync message size"
        )
    return best_message


def apply_sync_response(
    *, signed_response: Mapping[str, object],
    trusted_node_keys: Mapping[str, bytes],
    local_node_id: str, cluster_id: str, scope_id: str,
    now: str, ledger: SQLiteSnapshotWitnessLedger,
    policy: SnapshotWitnessPolicy,
    replay_store: SQLiteSnapshotWitnessReplayStore,
    historical_policies: Mapping[str, SnapshotWitnessPolicy] | None = None,
    max_age_seconds: int = 300,
    max_future_skew_seconds: int = 30,
) -> dict[str, object]:
    """Reserve, verify, and commit a response; retries recover after interruption."""
    reserved = replay_store.begin_receive(
        signed_response, trusted_node_keys=trusted_node_keys,
        expected_cluster_id=cluster_id, expected_scope_id=scope_id,
        expected_recipient_node_id=local_node_id, now=now,
        max_age_seconds=max_age_seconds,
        max_future_skew_seconds=max_future_skew_seconds,
    )
    if reserved["status"] == "already_accepted":
        return {"status": "already_accepted", "message_id": reserved["message_id"]}
    statement = reserved["statement"]
    if statement["message_type"] != "sync_response":
        replay_store.reject_receive(str(reserved["message_id"]))
        raise SnapshotWitnessSyncRuntimeError("only sync_response messages can be applied")

    payload = statement["payload"]
    certificates = payload["certificates"]
    expected_generation = payload["from_generation"] + 1
    previous_hash = None
    # begin_receive has already bound the first predecessor to the request's
    # durable known-head hash. The ledger independently checks the local head.
    if certificates:
        first = certificates[0].get("certificate")
        if not isinstance(first, Mapping):
            replay_store.reject_receive(str(reserved["message_id"]))
            raise SnapshotWitnessSyncRuntimeError("certificate envelope must contain an object")
        previous_hash = first.get("previous_attestation_sha256")
    elif payload["to_generation"] != payload["from_generation"]:
        replay_store.reject_receive(str(reserved["message_id"]))
        raise SnapshotWitnessSyncRuntimeError("empty response has a non-empty generation range")

    accepted: list[dict[str, object]] = []
    try:
        for item in certificates:
            if not isinstance(item, Mapping) or set(item) != {
                "generation", "certificate_sha256", "accepted_at", "certificate"
            }:
                raise SnapshotWitnessSyncRuntimeError("certificate history entry fields mismatch")
            certificate = item["certificate"]
            if not isinstance(certificate, Mapping):
                raise SnapshotWitnessSyncRuntimeError("certificate must be an object")
            generation = item["generation"]
            if (isinstance(generation, bool) or not isinstance(generation, int)
                    or generation != expected_generation
                    or certificate.get("generation") != expected_generation):
                raise SnapshotWitnessSyncRuntimeError("certificate generations are not contiguous")
            if certificate.get("scope_id") != scope_id:
                raise SnapshotWitnessSyncRuntimeError("certificate scope mismatch")
            if certificate.get("previous_attestation_sha256") != previous_hash:
                raise SnapshotWitnessSyncRuntimeError("certificate predecessor chain mismatch")
            expected_hash = item["certificate_sha256"]
            if (not isinstance(expected_hash, str) or len(expected_hash) != 64
                    or any(char not in "0123456789abcdef" for char in expected_hash)):
                raise SnapshotWitnessSyncRuntimeError("certificate_sha256 is invalid")

            result = ledger.accept_quorum(
                scope_id=scope_id,
                attestations=certificate["attestations"],
                policy=policy,
                expected_snapshot_sha256=certificate["snapshot_sha256"],
                expected_verified_heads_sha256=certificate["verified_heads_sha256"],
                accepted_at=item["accepted_at"],
                historical_policies=historical_policies,
            )
            if result["certificate_sha256"] != expected_hash:
                raise SnapshotWitnessSyncRuntimeError(
                    "locally verified certificate digest differs from received history"
                )
            accepted.append({
                "generation": generation,
                "certificate_sha256": expected_hash,
                "status": result["status"],
            })
            previous_hash = expected_hash
            expected_generation += 1

        if expected_generation - 1 != payload["to_generation"]:
            raise SnapshotWitnessSyncRuntimeError("response final generation does not match payload")
    except (SnapshotWitnessLedgerError, SnapshotWitnessSyncRuntimeError):
        replay_store.reject_receive(str(reserved["message_id"]))
        raise
    except (KeyError, TypeError, ValueError) as exc:
        replay_store.reject_receive(str(reserved["message_id"]))
        raise SnapshotWitnessSyncRuntimeError(f"invalid certificate history entry: {exc}") from exc

    # If the process crashes after ledger commit but before this call, the
    # inbox row remains processing. A retry is safe because accept_quorum
    # returns already_accepted for the exact same certificate.
    replay_store.complete_receive(str(reserved["message_id"]))
    overall_status = (
        "already_accepted"
        if accepted and all(item["status"] == "already_accepted" for item in accepted)
        else "accepted"
    )
    return {
        "status": overall_status,
        "message_id": reserved["message_id"],
        "request_id": reserved["request_id"],
        "from_generation": payload["from_generation"],
        "to_generation": payload["to_generation"],
        "certificates": accepted,
    }


__all__ = [
    "SnapshotWitnessSyncRuntimeError", "create_sync_request",
    "build_sync_response", "apply_sync_response",
]
