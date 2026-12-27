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


def _insert_inbox_row(db, *, message_id, message_type="sync_request",
                      request_id=None, received_at=NOW, status="accepted"):
    db.execute(
        "INSERT INTO received_sync_messages "
        "(message_id, sender_node_id, message_type, request_id, cluster_id, "
        "scope_id, issued_at, received_at, message_sha256, status) "
        "VALUES (?, 'node-a', ?, ?, ?, ?, ?, ?, ?, ?)",
        (message_id, message_type, request_id, CLUSTER, SCOPE, NOW,
         received_at, "a" * 64, status),
    )


def test_received_cleanup_deletes_only_old_terminal_rows_in_bounded_batches(tmp_path):
    import sqlite3

    store = SQLiteSnapshotWitnessReplayStore(tmp_path / "inbox-cleanup.db")
    with sqlite3.connect(store.database) as db:
        _insert_inbox_row(db, message_id="old-accepted",
                          received_at="2026-12-26T23:00:00Z", status="accepted")
        _insert_inbox_row(db, message_id="old-rejected",
                          received_at="2026-12-26T22:00:00Z", status="rejected")
        _insert_inbox_row(db, message_id="boundary",
                          received_at=NOW, status="accepted")
        _insert_inbox_row(db, message_id="processing",
                          received_at="2026-12-26T20:00:00Z", status="processing")

    assert store.delete_received_before(NOW, batch_size=1) == 1
    assert store.delete_received_before(NOW, batch_size=1) == 1
    assert store.delete_received_before(NOW, batch_size=1) == 0
    with sqlite3.connect(store.database) as db:
        remaining = dict(db.execute(
            "SELECT message_id, status FROM received_sync_messages"
        ).fetchall())
    assert remaining == {"boundary": "accepted", "processing": "processing"}


def test_received_cleanup_uses_parsed_utc_timestamps_for_fractional_boundary(tmp_path):
    import sqlite3

    store = SQLiteSnapshotWitnessReplayStore(tmp_path / "fractional-cleanup.db")
    with sqlite3.connect(store.database) as db:
        _insert_inbox_row(
            db, message_id="before",
            received_at="2026-12-26T23:59:59.999999Z",
        )
        _insert_inbox_row(db, message_id="at-cutoff", received_at=NOW)

    assert store.delete_received_before(NOW, batch_size=10) == 1
    with sqlite3.connect(store.database) as db:
        assert db.execute(
            "SELECT message_id FROM received_sync_messages"
        ).fetchall() == [("at-cutoff",)]


def test_pending_cleanup_respects_strict_grace_and_processing_response_reference(tmp_path):
    import sqlite3

    store = SQLiteSnapshotWitnessReplayStore(tmp_path / "pending-cleanup.db")
    for request_id, expires_at in (
        ("old", "2026-12-26T23:58:00Z"),
        ("boundary", "2026-12-26T23:59:00Z"),
        ("processing-ref", "2026-12-26T23:57:00Z"),
    ):
        store.register_pending_request(
            request_id=request_id, peer_node_id="node-b",
            cluster_id=CLUSTER, scope_id=SCOPE,
            created_at="2026-12-26T23:00:00Z", expires_at=expires_at,
        )
    with sqlite3.connect(store.database) as db:
        _insert_inbox_row(
            db, message_id="response-processing",
            message_type="sync_response", request_id="processing-ref",
            received_at="2026-12-26T23:00:00Z", status="processing",
        )

    assert store.delete_expired_pending_requests(
        NOW, grace_seconds=60, batch_size=10
    ) == 1
    with sqlite3.connect(store.database) as db:
        remaining = {
            row[0] for row in db.execute(
                "SELECT request_id FROM pending_sync_requests"
            ).fetchall()
        }
    assert remaining == {"boundary", "processing-ref"}

    with sqlite3.connect(store.database) as db:
        db.execute(
            "UPDATE received_sync_messages SET status='accepted' "
            "WHERE message_id='response-processing'"
        )
    assert store.delete_expired_pending_requests(
        NOW, grace_seconds=60, batch_size=10
    ) == 1
    with sqlite3.connect(store.database) as db:
        assert db.execute(
            "SELECT request_id FROM pending_sync_requests"
        ).fetchall() == [("boundary",)]


@pytest.mark.parametrize(
    "kwargs",
    [
        {"grace_seconds": -1, "batch_size": 10},
        {"grace_seconds": True, "batch_size": 10},
        {"grace_seconds": 0, "batch_size": 0},
        {"grace_seconds": 0, "batch_size": True},
    ],
)
def test_pending_cleanup_rejects_invalid_bounds(tmp_path, kwargs):
    store = SQLiteSnapshotWitnessReplayStore(tmp_path / "invalid-pending-cleanup.db")
    with pytest.raises(SnapshotWitnessReplayError):
        store.delete_expired_pending_requests(NOW, **kwargs)


def test_retention_cleanup_rolls_back_when_delete_trigger_fails(tmp_path):
    import sqlite3

    store = SQLiteSnapshotWitnessReplayStore(tmp_path / "cleanup-rollback.db")
    with sqlite3.connect(store.database) as db:
        _insert_inbox_row(
            db, message_id="old",
            received_at="2026-12-26T23:00:00Z", status="accepted",
        )
        db.execute(
            "CREATE TRIGGER fail_inbox_cleanup BEFORE DELETE ON received_sync_messages "
            "BEGIN SELECT RAISE(ABORT, 'injected cleanup failure'); END"
        )
    with pytest.raises(sqlite3.IntegrityError, match="injected cleanup failure"):
        store.delete_received_before(NOW, batch_size=10)
    with sqlite3.connect(store.database) as db:
        assert db.execute(
            "SELECT message_id FROM received_sync_messages"
        ).fetchall() == [("old",)]


def test_replay_retention_schema_adds_integer_timestamp_indexes_and_backfills_legacy_rows(tmp_path):
    import sqlite3

    path = tmp_path / "legacy-retention-index.db"
    with sqlite3.connect(path) as db:
        db.executescript("""
            CREATE TABLE received_sync_messages (
                message_id TEXT PRIMARY KEY,
                sender_node_id TEXT NOT NULL,
                message_type TEXT NOT NULL,
                request_id TEXT,
                cluster_id TEXT NOT NULL,
                scope_id TEXT NOT NULL,
                issued_at TEXT NOT NULL,
                received_at TEXT NOT NULL,
                message_sha256 TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'accepted'
            );
            CREATE TABLE pending_sync_requests (
                request_id TEXT PRIMARY KEY,
                peer_node_id TEXT NOT NULL,
                cluster_id TEXT NOT NULL,
                scope_id TEXT NOT NULL,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                known_generation INTEGER NOT NULL DEFAULT 0,
                known_certificate_sha256 TEXT
            );
            CREATE UNIQUE INDEX idx_received_sync_messages_retention
                ON received_sync_messages(message_id);
            CREATE INDEX idx_pending_sync_requests_retention
                ON pending_sync_requests(request_id);
            INSERT INTO received_sync_messages VALUES (
                'legacy-inbox', 'node-a', 'sync_request', NULL,
                'cluster-prod', 'deployment-a', '2026-12-26T22:00:00Z',
                '2026-12-26T22:00:00Z', 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
                || 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'accepted'
            );
            INSERT INTO pending_sync_requests VALUES (
                'legacy-pending', 'node-b', 'cluster-prod', 'deployment-a',
                '2026-12-26T22:00:00Z', '2026-12-26T22:30:00Z', 0, NULL
            );
        """)

    store = SQLiteSnapshotWitnessReplayStore(path)
    with sqlite3.connect(store.database) as db:
        inbox_columns = {row[1] for row in db.execute(
            "PRAGMA table_info(received_sync_messages)"
        )}
        pending_columns = {row[1] for row in db.execute(
            "PRAGMA table_info(pending_sync_requests)"
        )}
        assert "received_at_us" in inbox_columns
        assert "expires_at_us" in pending_columns
        indexes = {
            row[1] for row in db.execute("PRAGMA index_list(received_sync_messages)")
        }
        pending_indexes = {
            row[1] for row in db.execute("PRAGMA index_list(pending_sync_requests)")
        }
        assert "idx_received_sync_messages_retention" in indexes
        assert "idx_pending_sync_requests_retention" in pending_indexes
        inbox_index = db.execute(
            "PRAGMA index_info(idx_received_sync_messages_retention)"
        ).fetchall()
        pending_index = db.execute(
            "PRAGMA index_info(idx_pending_sync_requests_retention)"
        ).fetchall()
        assert tuple(row[2] for row in inbox_index) == (
            "status", "received_at_us", "message_id"
        )
        assert tuple(row[2] for row in pending_index) == (
            "expires_at_us", "request_id"
        )
        assert next(
            row[2] for row in db.execute("PRAGMA index_list(received_sync_messages)")
            if row[1] == "idx_received_sync_messages_retention"
        ) == 0
        assert db.execute(
            "SELECT received_at_us FROM received_sync_messages WHERE message_id='legacy-inbox'"
        ).fetchone() == (None,)
        assert db.execute(
            "SELECT expires_at_us FROM pending_sync_requests WHERE request_id='legacy-pending'"
        ).fetchone() == (None,)

    assert store.delete_received_before(NOW, batch_size=10) == 1
    assert store.delete_expired_pending_requests(
        NOW, grace_seconds=0, batch_size=10
    ) == 1


def test_new_replay_and_pending_rows_write_indexed_timestamps(tmp_path):
    import sqlite3

    sender = NodeSigner("node-a")
    peer = NodeSigner("node-b")
    store = SQLiteSnapshotWitnessReplayStore(tmp_path / "indexed-writes.db")
    store.register_pending_request(
        request_id="indexed-pending", peer_node_id="node-b",
        cluster_id=CLUSTER, scope_id=SCOPE,
        created_at=NOW, expires_at="2026-12-27T00:05:00.123456Z",
    )
    accept(store, signed_request(sender), {"node-a": sender.public_bytes})

    with sqlite3.connect(store.database) as db:
        inbox_timestamp = db.execute(
            "SELECT received_at_us FROM received_sync_messages"
        ).fetchone()[0]
        pending_timestamp = db.execute(
            "SELECT expires_at_us FROM pending_sync_requests WHERE request_id='indexed-pending'"
        ).fetchone()[0]
    assert inbox_timestamp == 1798329600000000
    assert pending_timestamp == 1798329900123456


def test_indexed_cleanup_backfills_large_legacy_backlogs_without_cursor_stall(tmp_path):
    import sqlite3

    path = tmp_path / "large-legacy-retention.db"
    with sqlite3.connect(path) as db:
        db.executescript("""
            CREATE TABLE received_sync_messages (
                message_id TEXT PRIMARY KEY,
                sender_node_id TEXT NOT NULL,
                message_type TEXT NOT NULL,
                request_id TEXT,
                cluster_id TEXT NOT NULL,
                scope_id TEXT NOT NULL,
                issued_at TEXT NOT NULL,
                received_at TEXT NOT NULL,
                message_sha256 TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'accepted'
            );
            CREATE TABLE pending_sync_requests (
                request_id TEXT PRIMARY KEY,
                peer_node_id TEXT NOT NULL,
                cluster_id TEXT NOT NULL,
                scope_id TEXT NOT NULL,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                known_generation INTEGER NOT NULL DEFAULT 0,
                known_certificate_sha256 TEXT
            );
        """)
        db.executemany(
            "INSERT INTO received_sync_messages VALUES "
            "(?, 'node-a', 'sync_request', NULL, ?, ?, ?, ?, ?, 'accepted')",
            (
                (f"legacy-inbox-{i:04d}", CLUSTER, SCOPE, NOW,
                 "2026-12-26T23:00:00Z", "b" * 64)
                for i in range(1200)
            ),
        )
        db.executemany(
            "INSERT INTO pending_sync_requests VALUES (?, 'node-b', ?, ?, ?, ?, 0, NULL)",
            (
                (f"legacy-pending-{i:04d}", CLUSTER, SCOPE,
                 "2026-12-26T22:00:00Z", "2026-12-26T23:00:00Z")
                for i in range(1200)
            ),
        )

    store = SQLiteSnapshotWitnessReplayStore(path)
    assert store.delete_received_before(NOW, batch_size=7) == 7
    assert store.delete_expired_pending_requests(
        NOW, grace_seconds=0, batch_size=9
    ) == 9

    with sqlite3.connect(store.database) as db:
        assert db.execute(
            "SELECT COUNT(*) FROM received_sync_messages WHERE received_at_us IS NULL"
        ).fetchone() == (0,)
        assert db.execute(
            "SELECT COUNT(*) FROM pending_sync_requests WHERE expires_at_us IS NULL"
        ).fetchone() == (0,)
        assert db.execute(
            "SELECT COUNT(*) FROM received_sync_messages"
        ).fetchone() == (1193,)
        assert db.execute(
            "SELECT COUNT(*) FROM pending_sync_requests"
        ).fetchone() == (1191,)
