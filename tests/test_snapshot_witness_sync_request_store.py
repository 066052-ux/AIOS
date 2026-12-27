from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from kee.snapshot_witness_replay import SnapshotWitnessReplayError
from kee.snapshot_witness_sync import create_sync_message, _message_digest
from kee.snapshot_witness_sync_request_store import (
    SQLiteSnapshotWitnessSyncRequestStore,
    build_sync_response_once,
)

NOW = "2026-12-27T00:00:00Z"
CLUSTER = "request-replay-cluster"
SCOPE = "request-replay-scope"


class NodeSigner:
    def __init__(self, node_id):
        self.node_id = node_id
        self.private_key = Ed25519PrivateKey.generate()

    def sign_digest(self, digest):
        return self.private_key.sign(digest)

    @property
    def public_bytes(self):
        return self.private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )


def make_request(signer):
    return create_sync_message(
        message_type="sync_request",
        cluster_id=CLUSTER,
        scope_id=SCOPE,
        recipient_node_id="node-b",
        signer=signer,
        issued_at=NOW,
        payload={"known_generation": 0, "known_certificate_sha256": None},
    )


def process(store, request, signer, callback, *, now=NOW):
    return store.get_or_create_response(
        request,
        trusted_node_keys={"node-a": signer.public_bytes},
        expected_cluster_id=CLUSTER,
        expected_scope_id=SCOPE,
        expected_recipient_node_id="node-b",
        now=now,
        build_response=callback,
    )


def test_duplicate_request_returns_exact_persisted_response_after_restart(tmp_path):
    sender = NodeSigner("node-a")
    request = make_request(sender)
    response = {"statement": {"message_id": "stable-response"}, "signature_hex": "a" * 128}
    calls = []
    store = SQLiteSnapshotWitnessSyncRequestStore(tmp_path / "requests.db")

    first = process(store, request, sender, lambda: calls.append("built") or response)
    restarted = SQLiteSnapshotWitnessSyncRequestStore(tmp_path / "requests.db")
    second = process(restarted, request, sender, lambda: calls.append("rebuilt") or {})

    assert first == {"status": "accepted", "message_id": request["statement"]["message_id"],
                     "response": response}
    assert second == {"status": "already_processed",
                      "message_id": request["statement"]["message_id"],
                      "response": response}
    assert calls == ["built"]


def test_expired_duplicate_request_returns_cached_response_without_rebuilding(tmp_path):
    sender = NodeSigner("node-a")
    request = make_request(sender)
    response = {"response": "original-signed-envelope"}
    calls = []
    store = SQLiteSnapshotWitnessSyncRequestStore(tmp_path / "requests.db")

    first = process(store, request, sender, lambda: calls.append("built") or response)
    retry = process(
        store,
        request,
        sender,
        lambda: calls.append("rebuilt") or {"response": "different"},
        now="2026-12-27T00:10:00Z",
    )

    assert first["status"] == "accepted"
    assert retry == {
        "status": "already_processed",
        "message_id": request["statement"]["message_id"],
        "response": response,
    }
    assert calls == ["built"]


def test_concurrent_duplicate_requests_build_only_one_response(tmp_path):
    sender = NodeSigner("node-a")
    request = make_request(sender)
    store_path = tmp_path / "requests.db"
    store = SQLiteSnapshotWitnessSyncRequestStore(store_path)
    response = {"response": "same"}
    calls = []

    def deliver(_):
        def build():
            calls.append(1)
            return response

        return process(store, request, sender, build)

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(deliver, range(2)))

    assert sorted(result["status"] for result in results) == [
        "accepted", "already_processed"
    ]
    assert all(result["response"] == response for result in results)
    assert len(calls) == 1


def test_same_request_message_id_with_different_signed_content_is_equivocation(tmp_path):
    sender = NodeSigner("node-a")
    request = make_request(sender)
    store = SQLiteSnapshotWitnessSyncRequestStore(tmp_path / "requests.db")
    process(store, request, sender, lambda: {"response": "first"})

    conflicting_statement = {
        **request["statement"],
        "payload": {"known_generation": 1, "known_certificate_sha256": sha256(b"x").hexdigest()},
    }
    conflicting = {
        "statement": conflicting_statement,
        "signature_hex": sender.sign_digest(_message_digest(conflicting_statement)).hex(),
    }

    with pytest.raises(SnapshotWitnessReplayError, match="message_id equivocation"):
        process(store, conflicting, sender, lambda: {"response": "second"})


def test_stale_or_future_requests_are_rejected_before_persistence(tmp_path):
    sender = NodeSigner("node-a")
    store = SQLiteSnapshotWitnessSyncRequestStore(tmp_path / "requests.db")
    stale_statement = {**make_request(sender)["statement"], "issued_at": "2026-12-26T23:00:00Z"}
    stale = {"statement": stale_statement,
             "signature_hex": sender.sign_digest(_message_digest(stale_statement)).hex()}

    with pytest.raises(SnapshotWitnessReplayError, match="sync message is stale"):
        process(store, stale, sender, lambda: {"response": "never"})

    future_statement = {**make_request(sender)["statement"], "issued_at": "2026-12-27T00:01:00Z"}
    future = {"statement": future_statement,
              "signature_hex": sender.sign_digest(_message_digest(future_statement)).hex()}
    with pytest.raises(SnapshotWitnessReplayError, match="too far in the future"):
        process(store, future, sender, lambda: {"response": "never"})


def test_response_builder_failure_rolls_back_reservation_and_allows_retry(tmp_path):
    sender = NodeSigner("node-a")
    request = make_request(sender)
    store = SQLiteSnapshotWitnessSyncRequestStore(tmp_path / "requests.db")

    with pytest.raises(RuntimeError, match="temporary responder failure"):
        process(
            store, request, sender,
            lambda: (_ for _ in ()).throw(RuntimeError("temporary responder failure")),
        )

    retried = process(store, request, sender, lambda: {"response": "recovered"})
    assert retried["status"] == "accepted"
    assert retried["response"] == {"response": "recovered"}


def test_runtime_response_builder_returns_same_signed_envelope_on_retry(tmp_path):
    sender = NodeSigner("node-a")
    responder = NodeSigner("node-b")
    request = make_request(sender)

    class EmptyLedger:
        def get_history(self, scope_id, *, policy, historical_policies=None):
            assert scope_id == SCOPE
            return ()

    store = SQLiteSnapshotWitnessSyncRequestStore(tmp_path / "requests.db")
    kwargs = {
        "request_store": store,
        "signed_request": request,
        "trusted_node_keys": {"node-a": sender.public_bytes},
        "local_node_id": "node-b",
        "signer": responder,
        "cluster_id": CLUSTER,
        "scope_id": SCOPE,
        "ledger": EmptyLedger(),
        "policy": object(),
        "issued_at": NOW,
        "now": NOW,
    }
    first = build_sync_response_once(**kwargs)
    second = build_sync_response_once(**kwargs)

    assert first["status"] == "accepted"
    assert second["status"] == "already_processed"
    assert first["response"] == second["response"]
    assert first["response"]["statement"]["message_type"] == "sync_response"
    assert first["response"]["statement"]["request_id"] == request["statement"]["message_id"]


def test_request_store_rejects_in_memory_database(tmp_path):
    with pytest.raises(ValueError, match="requires file-backed SQLite"):
        SQLiteSnapshotWitnessSyncRequestStore(":memory:")


def test_request_store_expands_home_directory(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    store = SQLiteSnapshotWitnessSyncRequestStore("~/requests.db")

    assert store.database == str(tmp_path / "requests.db")
    assert (tmp_path / "requests.db").is_file()


def test_invalid_signature_does_not_reserve_request_message_id(tmp_path):
    sender = NodeSigner("node-a")
    request = make_request(sender)
    tampered = {
        "statement": request["statement"],
        "signature_hex": ("0" if request["signature_hex"][0] != "0" else "1")
        + request["signature_hex"][1:],
    }
    store = SQLiteSnapshotWitnessSyncRequestStore(tmp_path / "requests.db")

    with pytest.raises(SnapshotWitnessReplayError, match="signature verification failed"):
        process(store, tampered, sender, lambda: {"response": "invalid"})

    accepted = process(store, request, sender, lambda: {"response": "valid"})
    assert accepted["status"] == "accepted"
    assert accepted["response"] == {"response": "valid"}



def _crash_request_builder_process(database, request, trusted_public_key):
    import os

    store = SQLiteSnapshotWitnessSyncRequestStore(database)
    store.get_or_create_response(
        request,
        trusted_node_keys={"node-a": trusted_public_key},
        expected_cluster_id=CLUSTER,
        expected_scope_id=SCOPE,
        expected_recipient_node_id="node-b",
        now=NOW,
        build_response=lambda: os._exit(23),
    )


def test_process_crash_during_builder_rolls_back_request_transaction(tmp_path):
    import multiprocessing

    sender = NodeSigner("node-a")
    request = make_request(sender)
    database = str(tmp_path / "crash-recovery.db")
    SQLiteSnapshotWitnessSyncRequestStore(database)

    context = multiprocessing.get_context("spawn")
    child = context.Process(
        target=_crash_request_builder_process,
        args=(database, request, sender.public_bytes),
    )
    child.start()
    child.join(timeout=15)
    if child.is_alive():
        child.terminate()
        child.join(timeout=5)
        pytest.fail("request builder child process did not terminate")
    assert child.exitcode == 23

    recovered_store = SQLiteSnapshotWitnessSyncRequestStore(database)
    recovered = recovered_store.get_or_create_response(
        request,
        trusted_node_keys={"node-a": sender.public_bytes},
        expected_cluster_id=CLUSTER,
        expected_scope_id=SCOPE,
        expected_recipient_node_id="node-b",
        now=NOW,
        build_response=lambda: {"response": "recovered-after-process-crash"},
    )
    assert recovered["status"] == "accepted"
    assert recovered["response"] == {
        "response": "recovered-after-process-crash"
    }



def _concurrent_request_process(database, request, trusted_public_key, barrier, results, builds):
    import multiprocessing

    store = SQLiteSnapshotWitnessSyncRequestStore(database)
    barrier.wait(timeout=10)

    def build_response():
        builds.put("built")
        return {"response": "single-cross-process-response"}

    try:
        result = store.get_or_create_response(
            request,
            trusted_node_keys={"node-a": trusted_public_key},
            expected_cluster_id=CLUSTER,
            expected_scope_id=SCOPE,
            expected_recipient_node_id="node-b",
            now=NOW,
            build_response=build_response,
        )
        results.put(result)
    except Exception as exc:
        results.put({"error": repr(exc)})
        raise


def test_concurrent_duplicate_requests_across_processes_build_one_response(tmp_path):
    import multiprocessing
    from queue import Empty

    sender = NodeSigner("node-a")
    request = make_request(sender)
    database = str(tmp_path / "cross-process-requests.db")
    SQLiteSnapshotWitnessSyncRequestStore(database)

    context = multiprocessing.get_context("spawn")
    barrier = context.Barrier(2)
    results = context.Queue()
    builds = context.Queue()
    processes = [
        context.Process(
            target=_concurrent_request_process,
            args=(database, request, sender.public_bytes, barrier, results, builds),
        )
        for _ in range(2)
    ]

    for child in processes:
        child.start()
    for child in processes:
        child.join(timeout=20)
        if child.is_alive():
            child.terminate()
            child.join(timeout=5)
            pytest.fail("concurrent request process did not terminate")

    assert [child.exitcode for child in processes] == [0, 0]
    outcomes = [results.get(timeout=5) for _ in range(2)]
    assert all("error" not in outcome for outcome in outcomes)
    assert sorted(outcome["status"] for outcome in outcomes) == [
        "accepted", "already_processed"
    ]
    assert all(
        outcome["response"] == {"response": "single-cross-process-response"}
        for outcome in outcomes
    )

    assert builds.get(timeout=5) == "built"
    with pytest.raises(Empty):
        builds.get(timeout=0.2)


def test_explicit_retention_cleanup_deletes_only_records_before_utc_cutoff(tmp_path):
    sender = NodeSigner("node-a")
    first_request = make_request(sender)
    boundary_request = make_request(sender)
    second_request = make_request(sender)
    store = SQLiteSnapshotWitnessSyncRequestStore(tmp_path / "retention.db")

    first = process(
        store, first_request, sender, lambda: {"response": "first"},
        now="2026-12-27T00:00:00.100000Z",
    )
    boundary = process(
        store, boundary_request, sender, lambda: {"response": "boundary"},
        now="2026-12-27T00:00:00.500000Z",
    )
    second = process(
        store, second_request, sender, lambda: {"response": "second"},
        now="2026-12-27T00:00:00.900000Z",
    )
    assert first["status"] == boundary["status"] == second["status"] == "accepted"

    cutoff = "2026-12-27T00:00:00.500000Z"
    deleted = store.delete_processed_before(cutoff)
    assert deleted == 1
    assert store.delete_processed_before(cutoff) == 0

    # A row exactly at the cutoff and newer rows remain protected.
    for request, response in (
        (boundary_request, {"response": "boundary"}),
        (second_request, {"response": "second"}),
    ):
        replay = process(
            store, request, sender, lambda: {"response": "rebuilt"},
            now="2026-12-27T00:00:00.900000Z",
        )
        assert replay["status"] == "already_processed"
        assert replay["response"] == response

    # The earlier record was deliberately purged; its old request is now
    # rejected by first-delivery freshness checks rather than replayed.
    with pytest.raises(SnapshotWitnessReplayError, match="sync message is stale"):
        process(
            store, first_request, sender, lambda: {"response": "rebuilt"},
            now="2026-12-27T00:10:00Z",
        )


def test_retention_cleanup_requires_utc_z_cutoff(tmp_path):
    store = SQLiteSnapshotWitnessSyncRequestStore(tmp_path / "retention.db")

    with pytest.raises(SnapshotWitnessReplayError, match="received_before must be UTC"):
        store.delete_processed_before("2026-12-27T00:00:00+00:00")



def test_retention_cleanup_is_bounded_across_repeated_batches(tmp_path):
    sender = NodeSigner("node-a")
    store = SQLiteSnapshotWitnessSyncRequestStore(tmp_path / "retention-batches.db")
    for index, received_at in enumerate((
        "2026-12-27T00:00:00.100000Z",
        "2026-12-27T00:00:00.200000Z",
        "2026-12-27T00:00:00.300000Z",
    )):
        request = make_request(sender)
        result = process(
            store, request, sender, lambda: {"response": str(index)},
            now=received_at,
        )
        assert result["status"] == "accepted"

    cutoff = "2026-12-27T00:00:01Z"
    assert store.delete_processed_before(cutoff, batch_size=2) == 2
    assert store.delete_processed_before(cutoff, batch_size=2) == 1
    assert store.delete_processed_before(cutoff, batch_size=2) == 0


def test_retention_cleanup_migrates_legacy_request_rows(tmp_path):
    """Backfill legacy receive timestamps before indexed cleanup is used."""
    import sqlite3

    database = tmp_path / "legacy-retention.db"
    with sqlite3.connect(database) as db:
        db.execute("""CREATE TABLE processed_sync_requests (
            message_id TEXT PRIMARY KEY,
            sender_node_id TEXT NOT NULL,
            cluster_id TEXT NOT NULL,
            scope_id TEXT NOT NULL,
            issued_at TEXT NOT NULL,
            received_at TEXT NOT NULL,
            message_sha256 TEXT NOT NULL,
            response_json TEXT NOT NULL
        )""")
        db.execute(
            "INSERT INTO processed_sync_requests VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                "legacy-message", "node-a", CLUSTER, SCOPE,
                "2026-12-27T00:00:00Z", "2026-12-27T00:00:00.123456Z",
                "digest", "{}",
            ),
        )

    store = SQLiteSnapshotWitnessSyncRequestStore(database)
    with sqlite3.connect(database) as db:
        indexed_time = db.execute(
            "SELECT received_at_us FROM processed_sync_requests "
            "WHERE message_id='legacy-message'"
        ).fetchone()[0]
        indexes = {
            row[1] for row in db.execute(
                "PRAGMA index_list(processed_sync_requests)"
            ).fetchall()
        }
    assert indexed_time == 1798329600123456
    assert "idx_processed_sync_requests_received_at_us" in indexes
    assert store.delete_processed_before("2026-12-27T00:00:01Z") == 1


@pytest.mark.parametrize("batch_size", [0, -1, True, 1.5, "10"])
def test_retention_cleanup_rejects_invalid_batch_size(tmp_path, batch_size):
    store = SQLiteSnapshotWitnessSyncRequestStore(tmp_path / "invalid-batch.db")
    with pytest.raises(SnapshotWitnessReplayError, match="batch_size must be a positive integer"):
        store.delete_processed_before("2026-12-27T00:00:01Z", batch_size=batch_size)


def _retention_cleanup_after_release(database, cutoff, ready, release, results):
    """Open the store before contention, then attempt cleanup after release."""
    store = SQLiteSnapshotWitnessSyncRequestStore(database)
    ready.set()
    if not release.wait(timeout=15):
        results.put({"error": "release event timed out"})
        return
    try:
        results.put({"deleted": store.delete_processed_before(cutoff, batch_size=50)})
    except Exception as exc:
        results.put({"error": repr(exc)})
        raise


def test_legacy_migration_backfills_large_history_without_losing_rows(tmp_path):
    import sqlite3

    database = tmp_path / "large-legacy-retention.db"
    row_count = 2500
    received_at = "2026-12-27T00:00:00.123456Z"
    with sqlite3.connect(database) as db:
        db.execute("""CREATE TABLE processed_sync_requests (
            message_id TEXT PRIMARY KEY,
            sender_node_id TEXT NOT NULL,
            cluster_id TEXT NOT NULL,
            scope_id TEXT NOT NULL,
            issued_at TEXT NOT NULL,
            received_at TEXT NOT NULL,
            message_sha256 TEXT NOT NULL,
            response_json TEXT NOT NULL
        )""")
        db.executemany(
            "INSERT INTO processed_sync_requests VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                (
                    f"legacy-{index:05d}", "node-a", CLUSTER, SCOPE,
                    "2026-12-27T00:00:00Z", received_at, "digest", "{}",
                )
                for index in range(row_count)
            ),
        )

    SQLiteSnapshotWitnessSyncRequestStore(database)
    with sqlite3.connect(database) as db:
        count, min_timestamp, max_timestamp, null_count = db.execute(
            "SELECT COUNT(*), MIN(received_at_us), MAX(received_at_us), "
            "SUM(received_at_us IS NULL) FROM processed_sync_requests"
        ).fetchone()

    assert count == row_count
    assert min_timestamp == max_timestamp == 1798329600123456
    assert null_count == 0


def test_retention_cleanup_backfills_rows_written_by_legacy_process(tmp_path):
    import sqlite3

    database = tmp_path / "rolling-upgrade-retention.db"
    store = SQLiteSnapshotWitnessSyncRequestStore(database)
    legacy_received_at = "2026-12-27T00:00:00.123456Z"
    with sqlite3.connect(database) as db:
        # Simulate an older process that knows the original columns only.
        db.execute(
            "INSERT INTO processed_sync_requests "
            "(message_id, sender_node_id, cluster_id, scope_id, issued_at, "
            "received_at, message_sha256, response_json) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                "legacy-writer-row", "node-a", CLUSTER, SCOPE,
                "2026-12-27T00:00:00Z", legacy_received_at, "digest", "{}",
            ),
        )
        assert db.execute(
            "SELECT received_at_us FROM processed_sync_requests "
            "WHERE message_id='legacy-writer-row'"
        ).fetchone()[0] is None

    # The maintenance operation repairs the legacy row and then deletes it
    # using the indexed UTC-microsecond cutoff.
    assert store.delete_processed_before(
        "2026-12-27T00:00:01Z", batch_size=10
    ) == 1
    with sqlite3.connect(database) as db:
        assert db.execute(
            "SELECT COUNT(*) FROM processed_sync_requests "
            "WHERE message_id='legacy-writer-row'"
        ).fetchone()[0] == 0


def test_retention_cleanup_rolls_back_legacy_backfill_on_bad_timestamp(tmp_path):
    import sqlite3

    database = tmp_path / "rolling-upgrade-bad-timestamp.db"
    store = SQLiteSnapshotWitnessSyncRequestStore(database)
    with sqlite3.connect(database) as db:
        # The valid row sorts first so its backfill is attempted before the
        # malformed row raises, proving the entire repair batch rolls back.
        db.executemany(
            "INSERT INTO processed_sync_requests "
            "(message_id, sender_node_id, cluster_id, scope_id, issued_at, "
            "received_at, message_sha256, response_json) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            [
                (
                    "a-valid-legacy-row", "node-a", CLUSTER, SCOPE,
                    "2026-12-27T00:00:00Z", "2026-12-27T00:00:00.123456Z",
                    "digest-a", "{}",
                ),
                (
                    "z-invalid-legacy-row", "node-a", CLUSTER, SCOPE,
                    "2026-12-27T00:00:00Z", "not-a-valid-utc-time",
                    "digest-z", "{}",
                ),
            ],
        )

    with pytest.raises(
        SnapshotWitnessReplayError,
        match="received_at must be UTC with Z suffix",
    ):
        store.delete_processed_before("2026-12-27T00:00:01Z", batch_size=10)

    with sqlite3.connect(database) as db:
        rows = db.execute(
            "SELECT message_id, received_at_us FROM processed_sync_requests "
            "ORDER BY message_id"
        ).fetchall()
        assert rows == [
            ("a-valid-legacy-row", None),
            ("z-invalid-legacy-row", None),
        ]

        db.execute(
            "UPDATE processed_sync_requests SET received_at=? "
            "WHERE message_id=?",
            ("2026-12-27T00:00:00.654321Z", "z-invalid-legacy-row"),
        )

    assert store.delete_processed_before(
        "2026-12-27T00:00:01Z", batch_size=10
    ) == 2
    with sqlite3.connect(database) as db:
        assert db.execute(
            "SELECT COUNT(*) FROM processed_sync_requests"
        ).fetchone()[0] == 0


def test_retention_cleanup_rolls_back_entire_batch_on_delete_failure(tmp_path):
    import sqlite3

    sender = NodeSigner("node-a")
    database = tmp_path / "cleanup-rollback.db"
    store = SQLiteSnapshotWitnessSyncRequestStore(database)
    for index in range(3):
        request = make_request(sender)
        result = process(
            store, request, sender, lambda index=index: {"response": str(index)},
            now=f"2026-12-27T00:00:00.00000{index}Z",
        )
        assert result["status"] == "accepted"

    with sqlite3.connect(database) as db:
        db.execute("""CREATE TRIGGER reject_retention_delete
            BEFORE DELETE ON processed_sync_requests
            BEGIN
                SELECT RAISE(ABORT, 'injected delete failure');
            END
        """)

    with pytest.raises(sqlite3.IntegrityError, match="injected delete failure"):
        store.delete_processed_before("2026-12-27T00:00:01Z", batch_size=3)

    with sqlite3.connect(database) as db:
        assert db.execute(
            "SELECT COUNT(*) FROM processed_sync_requests"
        ).fetchone()[0] == 3
        db.execute("DROP TRIGGER reject_retention_delete")

    assert store.delete_processed_before("2026-12-27T00:00:01Z", batch_size=3) == 3


def test_retention_cleanup_waits_for_writer_and_recovers_after_lock_release(tmp_path):
    import multiprocessing
    import sqlite3

    sender = NodeSigner("node-a")
    database = str(tmp_path / "cleanup-lock-recovery.db")
    store = SQLiteSnapshotWitnessSyncRequestStore(database)
    for index in range(2):
        request = make_request(sender)
        assert process(
            store, request, sender, lambda index=index: {"response": str(index)},
            now=f"2026-12-27T00:00:00.00000{index}Z",
        )["status"] == "accepted"

    context = multiprocessing.get_context("spawn")
    ready = context.Event()
    release = context.Event()
    results = context.Queue()
    child = context.Process(
        target=_retention_cleanup_after_release,
        args=(database, "2026-12-27T00:00:01Z", ready, release, results),
    )
    child.start()
    assert ready.wait(timeout=10), "cleanup worker did not initialize"

    with sqlite3.connect(database, timeout=5, isolation_level=None) as blocker:
        blocker.execute("BEGIN IMMEDIATE")
        release.set()
        # Give the child a chance to contend for the writer lock.
        import time
        time.sleep(0.25)
        blocker.commit()

    child.join(timeout=15)
    if child.is_alive():
        child.terminate()
        child.join(timeout=5)
        pytest.fail("cleanup worker did not recover after writer lock release")

    assert child.exitcode == 0
    outcome = results.get(timeout=5)
    assert outcome == {"deleted": 2}
    with sqlite3.connect(database) as db:
        assert db.execute(
            "SELECT COUNT(*) FROM processed_sync_requests"
        ).fetchone()[0] == 0


def _crash_mid_retention_delete(database, cutoff_us, deleted, exit_code):
    """Exit the process after DELETE but before COMMIT to simulate a crash."""
    import os
    import sqlite3

    db = sqlite3.connect(database, isolation_level=None)
    db.execute("BEGIN IMMEDIATE")
    db.execute(
        "DELETE FROM processed_sync_requests WHERE received_at_us < ?",
        (cutoff_us,),
    )
    deleted.set()
    # Deliberately bypass Python cleanup and SQLite connection close.
    os._exit(exit_code)


def test_retention_cleanup_recovers_after_process_crash_before_commit(tmp_path):
    import multiprocessing
    import sqlite3

    sender = NodeSigner("node-a")
    database = str(tmp_path / "cleanup-process-crash.db")
    store = SQLiteSnapshotWitnessSyncRequestStore(database)
    for index in range(2):
        request = make_request(sender)
        assert process(
            store, request, sender, lambda index=index: {"response": str(index)},
            now=f"2026-12-27T00:00:00.00000{index}Z",
        )["status"] == "accepted"

    context = multiprocessing.get_context("spawn")
    deleted = context.Event()
    child = context.Process(
        target=_crash_mid_retention_delete,
        args=(database, 1798329601000000, deleted, 23),
    )
    child.start()
    assert deleted.wait(timeout=10), "child did not reach uncommitted DELETE"
    child.join(timeout=10)
    if child.is_alive():
        child.terminate()
        child.join(timeout=5)
        pytest.fail("crash simulation child did not exit")

    assert child.exitcode == 23
    with sqlite3.connect(database) as db:
        assert db.execute(
            "SELECT COUNT(*) FROM processed_sync_requests"
        ).fetchone()[0] == 2

    # SQLite must have rolled back the uncommitted delete after process death.
    assert store.delete_processed_before(
        "2026-12-27T00:00:01Z", batch_size=2
    ) == 2
    with sqlite3.connect(database) as db:
        assert db.execute(
            "SELECT COUNT(*) FROM processed_sync_requests"
        ).fetchone()[0] == 0


@pytest.mark.parametrize(
    "index_definition",
    [
        "CREATE UNIQUE INDEX idx_processed_sync_requests_received_at_us "
        "ON processed_sync_requests(received_at_us, message_id)",
        "CREATE INDEX idx_processed_sync_requests_received_at_us "
        "ON processed_sync_requests(received_at_us, message_id) "
        "WHERE received_at_us IS NOT NULL",
    ],
    ids=["unique-index", "partial-index"],
)
def test_migration_rebuilds_unique_or_partial_retention_index(
    tmp_path, index_definition
):
    import sqlite3

    database = tmp_path / "legacy-retention-invalid-index-flags.db"
    with sqlite3.connect(database) as db:
        db.execute("""CREATE TABLE processed_sync_requests (
            message_id TEXT PRIMARY KEY,
            sender_node_id TEXT NOT NULL,
            cluster_id TEXT NOT NULL,
            scope_id TEXT NOT NULL,
            issued_at TEXT NOT NULL,
            received_at TEXT NOT NULL,
            received_at_us INTEGER,
            message_sha256 TEXT NOT NULL,
            response_json TEXT NOT NULL
        )""")
        db.execute(
            "INSERT INTO processed_sync_requests VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                "legacy-index-flags", "node-a", CLUSTER, SCOPE,
                "2026-12-27T00:00:00Z", "2026-12-27T00:00:00.123456Z",
                1798329600123456, "digest", "{}",
            ),
        )
        db.execute(index_definition)

    SQLiteSnapshotWitnessSyncRequestStore(database)

    with sqlite3.connect(database) as db:
        index_metadata = next(
            row for row in db.execute(
                "PRAGMA index_list(processed_sync_requests)"
            ).fetchall()
            if row[1] == "idx_processed_sync_requests_received_at_us"
        )
        index_columns = tuple(
            row[2] for row in db.execute(
                "PRAGMA index_info(idx_processed_sync_requests_received_at_us)"
            ).fetchall()
        )
        assert index_metadata[2] == 0
        assert index_metadata[4] == 0
        assert index_columns == ("received_at_us", "message_id")


def test_legacy_migration_rebuilds_misdefined_retention_index(tmp_path):
    import sqlite3

    database = tmp_path / "legacy-retention-wrong-index.db"
    index_name = "idx_processed_sync_requests_received_at_us"
    with sqlite3.connect(database) as db:
        db.execute("""CREATE TABLE processed_sync_requests (
            message_id TEXT PRIMARY KEY,
            sender_node_id TEXT NOT NULL,
            cluster_id TEXT NOT NULL,
            scope_id TEXT NOT NULL,
            issued_at TEXT NOT NULL,
            received_at TEXT NOT NULL,
            message_sha256 TEXT NOT NULL,
            response_json TEXT NOT NULL
        )""")
        db.execute(
            "INSERT INTO processed_sync_requests VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                "legacy-wrong-index", "node-a", CLUSTER, SCOPE,
                "2026-12-27T00:00:00Z", "2026-12-27T00:00:00.123456Z",
                "digest", "{}",
            ),
        )
        # Simulate a stale or manually altered index with the expected name
        # but the wrong indexed column.
        db.execute(
            f"CREATE INDEX {index_name} "
            "ON processed_sync_requests(message_id)"
        )

    SQLiteSnapshotWitnessSyncRequestStore(database)

    with sqlite3.connect(database) as db:
        index_columns = tuple(
            row[2] for row in db.execute(
                f"PRAGMA index_info({index_name})"
            ).fetchall()
        )
        index_metadata = next(
            row for row in db.execute(
                "PRAGMA index_list(processed_sync_requests)"
            ).fetchall()
            if row[1] == index_name
        )
        assert index_columns == ("received_at_us", "message_id")
        assert index_metadata[2] == 0
        assert index_metadata[4] == 0
        assert db.execute(
            "SELECT received_at_us FROM processed_sync_requests "
            "WHERE message_id='legacy-wrong-index'"
        ).fetchone()[0] == 1798329600123456


def test_legacy_migration_rolls_back_schema_and_recovers_after_bad_timestamp(tmp_path):
    import sqlite3

    database = tmp_path / "legacy-retention-bad-timestamp.db"
    with sqlite3.connect(database) as db:
        db.execute("""CREATE TABLE processed_sync_requests (
            message_id TEXT PRIMARY KEY,
            sender_node_id TEXT NOT NULL,
            cluster_id TEXT NOT NULL,
            scope_id TEXT NOT NULL,
            issued_at TEXT NOT NULL,
            received_at TEXT NOT NULL,
            message_sha256 TEXT NOT NULL,
            response_json TEXT NOT NULL
        )""")
        db.execute(
            "INSERT INTO processed_sync_requests VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                "legacy-bad-time", "node-a", CLUSTER, SCOPE,
                "2026-12-27T00:00:00Z", "not-a-valid-utc-time",
                "digest", "{}",
            ),
        )

    with pytest.raises(SnapshotWitnessReplayError, match="received_at must be UTC with Z suffix"):
        SQLiteSnapshotWitnessSyncRequestStore(database)

    with sqlite3.connect(database) as db:
        columns = {
            row[1] for row in db.execute(
                "PRAGMA table_info(processed_sync_requests)"
            ).fetchall()
        }
        assert "received_at_us" not in columns
        assert db.execute(
            "SELECT COUNT(*) FROM processed_sync_requests"
        ).fetchone()[0] == 1

        db.execute(
            "UPDATE processed_sync_requests SET received_at=? WHERE message_id=?",
            ("2026-12-27T00:00:00.123456Z", "legacy-bad-time"),
        )

    # A corrected legacy row can be migrated on a subsequent initialization.
    SQLiteSnapshotWitnessSyncRequestStore(database)
    with sqlite3.connect(database) as db:
        assert db.execute(
            "SELECT received_at_us FROM processed_sync_requests "
            "WHERE message_id='legacy-bad-time'"
        ).fetchone()[0] == 1798329600123456


def _initialize_request_store(database, started, results):
    started.set()
    try:
        SQLiteSnapshotWitnessSyncRequestStore(database)
        results.put({"status": "initialized"})
    except Exception as exc:
        results.put({"error": repr(exc)})
        raise


def test_migrated_store_initialization_does_not_wait_for_writer_lock(tmp_path):
    import multiprocessing
    import sqlite3

    database = str(tmp_path / "initialized-store-no-write-lock.db")
    SQLiteSnapshotWitnessSyncRequestStore(database)

    context = multiprocessing.get_context("spawn")
    started = context.Event()
    results = context.Queue()
    child = context.Process(
        target=_initialize_request_store,
        args=(database, started, results),
    )

    with sqlite3.connect(database, timeout=5, isolation_level=None) as blocker:
        blocker.execute("BEGIN IMMEDIATE")
        child.start()
        assert started.wait(timeout=10), "initializer process did not start"
        try:
            outcome = results.get(timeout=5)
        except Exception:
            blocker.rollback()
            child.join(timeout=10)
            if child.is_alive():
                child.terminate()
                child.join(timeout=5)
            pytest.fail("already-migrated initialization waited for a SQLite writer lock")
        else:
            blocker.commit()

    child.join(timeout=10)
    if child.is_alive():
        child.terminate()
        child.join(timeout=5)
        pytest.fail("initializer process did not exit")
    assert child.exitcode == 0
    assert outcome == {"status": "initialized"}


def _initialize_request_store_concurrently(database, start_barrier, results):
    try:
        start_barrier.wait(timeout=15)
        SQLiteSnapshotWitnessSyncRequestStore(database)
        results.put({"status": "initialized"})
    except Exception as exc:
        results.put({"error": repr(exc)})
        raise


def test_concurrent_legacy_initializers_serialize_and_complete_migration(tmp_path):
    import multiprocessing
    import sqlite3

    database = str(tmp_path / "concurrent-legacy-migration.db")
    row_count = 750
    received_at = "2026-12-27T00:00:00.654321Z"
    with sqlite3.connect(database) as db:
        db.execute("""CREATE TABLE processed_sync_requests (
            message_id TEXT PRIMARY KEY,
            sender_node_id TEXT NOT NULL,
            cluster_id TEXT NOT NULL,
            scope_id TEXT NOT NULL,
            issued_at TEXT NOT NULL,
            received_at TEXT NOT NULL,
            message_sha256 TEXT NOT NULL,
            response_json TEXT NOT NULL
        )""")
        db.executemany(
            "INSERT INTO processed_sync_requests VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                (
                    f"concurrent-legacy-{index:05d}", "node-a", CLUSTER, SCOPE,
                    "2026-12-27T00:00:00Z", received_at, "digest", "{}",
                )
                for index in range(row_count)
            ),
        )

    context = multiprocessing.get_context("spawn")
    start_barrier = context.Barrier(3)
    results = context.Queue()
    workers = [
        context.Process(
            target=_initialize_request_store_concurrently,
            args=(database, start_barrier, results),
        )
        for _ in range(2)
    ]
    for worker in workers:
        worker.start()

    try:
        # Release both initializers together so their schema checks and
        # BEGIN IMMEDIATE migration paths contend on the same legacy database.
        start_barrier.wait(timeout=15)
        for worker in workers:
            worker.join(timeout=20)
        for worker in workers:
            if worker.is_alive():
                pytest.fail("concurrent legacy initializer did not finish")
        assert [worker.exitcode for worker in workers] == [0, 0]
        outcomes = [results.get(timeout=5) for _ in workers]
        assert outcomes == [
            {"status": "initialized"},
            {"status": "initialized"},
        ]
    finally:
        for worker in workers:
            if worker.is_alive():
                worker.terminate()
                worker.join(timeout=5)

    with sqlite3.connect(database) as db:
        count, min_timestamp, max_timestamp, null_count = db.execute(
            "SELECT COUNT(*), MIN(received_at_us), MAX(received_at_us), "
            "SUM(received_at_us IS NULL) FROM processed_sync_requests"
        ).fetchone()
        index_columns = [
            row[2] for row in db.execute(
                "PRAGMA index_info(idx_processed_sync_requests_received_at_us)"
            ).fetchall()
        ]

    assert count == row_count
    assert min_timestamp == max_timestamp == 1798329600654321
    assert null_count == 0
    assert index_columns == ["received_at_us", "message_id"]
