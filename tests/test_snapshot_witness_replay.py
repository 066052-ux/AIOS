from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from kee.snapshot_witness_replay import (
    SnapshotWitnessReplayError,
    SQLiteSnapshotWitnessReplayStore,
)
from kee.snapshot_witness_sync import create_sync_message

NOW = "2026-12-27T00:00:00Z"
CLUSTER = "cluster-prod"
SCOPE = "deployment-a"


class NodeSigner:
    def __init__(self, node_id):
        self.node_id = node_id
        self.private = Ed25519PrivateKey.generate()

    def sign_digest(self, digest):
        return self.private.sign(digest)

    @property
    def public_bytes(self):
        return self.private.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )


def signed_request(signer, recipient="node-b", issued_at=NOW):
    return create_sync_message(
        message_type="sync_request",
        cluster_id=CLUSTER,
        scope_id=SCOPE,
        recipient_node_id=recipient,
        signer=signer,
        issued_at=issued_at,
        payload={"known_generation": 0, "known_certificate_sha256": None},
    )


def signed_response(signer, request_id, recipient="node-a", issued_at=NOW):
    return create_sync_message(
        message_type="sync_response",
        cluster_id=CLUSTER,
        scope_id=SCOPE,
        recipient_node_id=recipient,
        signer=signer,
        issued_at=issued_at,
        request_id=request_id,
        payload={"from_generation": 0, "to_generation": 0, "certificates": []},
    )


def accept(store, message, trusted, recipient="node-b", now=NOW):
    return store.accept_message(
        message,
        trusted_node_keys=trusted,
        expected_cluster_id=CLUSTER,
        expected_scope_id=SCOPE,
        expected_recipient_node_id=recipient,
        now=now,
    )


def test_received_message_id_is_persisted_and_rejected_after_restart(tmp_path):
    sender = NodeSigner("node-a")
    trusted = {"node-a": sender.public_bytes}
    message = signed_request(sender)
    store = SQLiteSnapshotWitnessReplayStore(tmp_path / "replay.db")

    result = accept(store, message, trusted)

    assert result["status"] == "accepted"
    restarted = SQLiteSnapshotWitnessReplayStore(tmp_path / "replay.db")
    with pytest.raises(SnapshotWitnessReplayError, match="replay detected"):
        accept(restarted, message, trusted)


def test_stale_and_future_sender_timestamps_are_rejected_using_receiver_clock(tmp_path):
    sender = NodeSigner("node-a")
    trusted = {"node-a": sender.public_bytes}
    store = SQLiteSnapshotWitnessReplayStore(tmp_path / "freshness.db")

    stale = signed_request(sender, issued_at="2026-12-26T23:50:00Z")
    with pytest.raises(SnapshotWitnessReplayError, match="stale"):
        accept(store, stale, trusted)

    future = signed_request(sender, issued_at="2026-12-27T00:10:00Z")
    with pytest.raises(SnapshotWitnessReplayError, match="future"):
        accept(store, future, trusted)


def test_pending_response_is_correlated_and_consumed_exactly_once(tmp_path):
    local = NodeSigner("node-a")
    peer = NodeSigner("node-b")
    trusted = {"node-b": peer.public_bytes}
    outbound = signed_request(local, recipient="node-b")
    request_id = outbound["statement"]["message_id"]
    store = SQLiteSnapshotWitnessReplayStore(tmp_path / "response.db")
    store.register_pending_request(
        request_id=request_id,
        peer_node_id="node-b",
        cluster_id=CLUSTER,
        scope_id=SCOPE,
        created_at=NOW,
        expires_at="2026-12-27T00:05:00Z",
    )
    response = signed_response(peer, request_id)

    result = accept(store, response, trusted, recipient="node-a")

    assert result["request_id"] == request_id
    with pytest.raises(SnapshotWitnessReplayError, match="replay detected|unsolicited"):
        accept(store, response, trusted, recipient="node-a")


def test_response_from_wrong_peer_does_not_consume_pending_request(tmp_path):
    peer = NodeSigner("node-b")
    attacker = NodeSigner("node-x")
    store = SQLiteSnapshotWitnessReplayStore(tmp_path / "wrong-peer.db")
    request_id = "outbound-request-1"
    store.register_pending_request(
        request_id=request_id,
        peer_node_id="node-b",
        cluster_id=CLUSTER,
        scope_id=SCOPE,
        created_at=NOW,
        expires_at="2026-12-27T00:05:00Z",
    )
    response = signed_response(attacker, request_id)

    with pytest.raises(SnapshotWitnessReplayError, match="does not match pending"):
        accept(store, response, {"node-x": attacker.public_bytes}, recipient="node-a")

    valid = signed_response(peer, request_id)
    assert accept(store, valid, {"node-b": peer.public_bytes}, recipient="node-a")["status"] == "accepted"


def test_expired_pending_request_rejects_response_and_does_not_mark_message_seen(tmp_path):
    peer = NodeSigner("node-b")
    store = SQLiteSnapshotWitnessReplayStore(tmp_path / "expired-pending.db")
    request_id = "outbound-request-2"
    store.register_pending_request(
        request_id=request_id,
        peer_node_id="node-b",
        cluster_id=CLUSTER,
        scope_id=SCOPE,
        created_at=NOW,
        expires_at="2026-12-27T00:01:00Z",
    )
    response = signed_response(peer, request_id)

    with pytest.raises(SnapshotWitnessReplayError, match="after request expiry"):
        accept(
            store, response, {"node-b": peer.public_bytes},
            recipient="node-a", now="2026-12-27T00:02:00Z",
        )

    assert accept(store, response, {"node-b": peer.public_bytes}, recipient="node-a")["status"] == "accepted"


def test_pending_request_registration_is_durable_and_unique(tmp_path):
    path = tmp_path / "pending.db"
    store = SQLiteSnapshotWitnessReplayStore(path)
    args = {
        "request_id": "request-persisted",
        "peer_node_id": "node-b",
        "cluster_id": CLUSTER,
        "scope_id": SCOPE,
        "created_at": NOW,
        "expires_at": "2026-12-27T00:05:00Z",
    }
    store.register_pending_request(**args)
    restarted = SQLiteSnapshotWitnessReplayStore(path)

    with pytest.raises(SnapshotWitnessReplayError, match="already registered"):
        restarted.register_pending_request(**args)


def test_request_with_future_clock_skew_boundary_is_accepted(tmp_path):
    sender = NodeSigner("node-a")
    trusted = {"node-a": sender.public_bytes}
    message = signed_request(sender, issued_at="2026-12-27T00:00:20Z")
    store = SQLiteSnapshotWitnessReplayStore(tmp_path / "skew.db")

    assert accept(store, message, trusted)["status"] == "accepted"



def test_processing_response_can_resume_after_message_and_pending_expiry(tmp_path):
    local = NodeSigner("node-a")
    peer = NodeSigner("node-b")
    request_id = "request-recovery-after-outage"
    path = tmp_path / "recovery.db"
    store = SQLiteSnapshotWitnessReplayStore(path)
    store.register_pending_request(
        request_id=request_id,
        peer_node_id="node-b",
        cluster_id=CLUSTER,
        scope_id=SCOPE,
        created_at=NOW,
        expires_at="2026-12-27T00:01:00Z",
    )
    response = signed_response(peer, request_id)
    kwargs = {
        "trusted_node_keys": {"node-b": peer.public_bytes},
        "expected_cluster_id": CLUSTER,
        "expected_scope_id": SCOPE,
        "expected_recipient_node_id": "node-a",
        "max_age_seconds": 300,
        "max_future_skew_seconds": 30,
    }

    first = store.begin_receive(response, now=NOW, **kwargs)
    assert first["status"] == "processing"

    restarted = SQLiteSnapshotWitnessReplayStore(path)
    resumed = restarted.begin_receive(
        response, now="2026-12-27T00:10:00Z", **kwargs
    )
    assert resumed["status"] == "processing"
    assert resumed["message_id"] == first["message_id"]


def test_replay_store_expands_home_directory(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    store = SQLiteSnapshotWitnessReplayStore("~/replay.db")

    assert store.database == str(tmp_path / "replay.db")
    assert (tmp_path / "replay.db").is_file()
