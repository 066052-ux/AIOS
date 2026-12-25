from pathlib import Path
import sqlite3

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from kee.anchor_protocol import PROTOCOL, sign_checkpoint
from kee.anchor_store import SQLiteAnchorService
from kee.anchor_outbox import AnchorOutboxConflictError, SQLiteAnchorOutbox


PRODUCER_SEED = bytes(range(32))
ANCHOR_SEED = bytes(reversed(range(32)))
PRODUCER_PRIVATE = Ed25519PrivateKey.from_private_bytes(PRODUCER_SEED)
PRODUCER_PUBLIC = PRODUCER_PRIVATE.public_key().public_bytes(
    encoding=serialization.Encoding.Raw,
    format=serialization.PublicFormat.Raw,
)
ANCHOR_PUBLIC = Ed25519PrivateKey.from_private_bytes(ANCHOR_SEED).public_key().public_bytes(
    encoding=serialization.Encoding.Raw,
    format=serialization.PublicFormat.Raw,
)


def envelope(**changes):
    value = {
        "protocol": PROTOCOL,
        "tenant_id": "tenant-a",
        "stream_id": "audit-main",
        "sequence": 1,
        "previous_checkpoint_sha256": None,
        "local_head_sha256": "a" * 64,
        "event_count": 1,
        "digest_version": 1,
        "schema_version": 1,
        "created_at": "2026-12-25T12:00:00Z",
        "producer_id": "kee-host",
        "key_id": "producer-key-1",
        "signature_algorithm": "Ed25519",
    }
    value.update(changes)
    return value


def signed(item):
    return sign_checkpoint(item, PRODUCER_SEED)


def remote(path):
    return SQLiteAnchorService(
        path,
        producer_keys={"producer-key-1": PRODUCER_PUBLIC},
        anchor_key_id="anchor-key-1",
        anchor_private_key=ANCHOR_SEED,
        clock=lambda: "2026-12-25T12:00:01Z",
    )


def keys():
    return {"anchor-key-1": ANCHOR_PUBLIC}


def test_enqueue_is_atomic_with_callers_local_event_transaction(tmp_path):
    path = tmp_path / "local.db"
    outbox = SQLiteAnchorOutbox(path)
    with sqlite3.connect(path) as db:
        db.execute("CREATE TABLE local_audit(event_id TEXT PRIMARY KEY)")
        db.commit()

    item = envelope()
    signature = signed(item)
    with sqlite3.connect(path) as db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("INSERT INTO local_audit VALUES ('event-1')")
        outbox.enqueue_in_transaction(db, item, signature)
        db.rollback()

    with sqlite3.connect(path) as db:
        assert db.execute("SELECT COUNT(*) FROM local_audit").fetchone()[0] == 0
        assert db.execute("SELECT COUNT(*) FROM kee_anchor_outbox").fetchone()[0] == 0


def test_enqueue_requires_active_transaction_and_valid_signature_length(tmp_path):
    outbox = SQLiteAnchorOutbox(tmp_path / "local.db")
    item = envelope()
    with sqlite3.connect(outbox.database) as db:
        with pytest.raises(RuntimeError, match="active transaction"):
            outbox.enqueue_in_transaction(db, item, signed(item))
        db.execute("BEGIN")
        with pytest.raises(ValueError, match="64-byte"):
            outbox.enqueue_in_transaction(db, item, b"short")
        db.rollback()


def test_duplicate_enqueue_is_idempotent_but_sequence_fork_is_rejected(tmp_path):
    outbox = SQLiteAnchorOutbox(tmp_path / "local.db")
    first = envelope()
    result = outbox.enqueue(first, signed(first))
    retry = outbox.enqueue(first, signed(first))
    assert result["status"] == "queued"
    assert retry["status"] == "already_queued"
    fork = envelope(local_head_sha256="b" * 64)
    with pytest.raises(AnchorOutboxConflictError, match="different checkpoint digest"):
        outbox.enqueue(fork, signed(fork))


def test_valid_remote_receipt_moves_outbox_to_anchored(tmp_path):
    outbox = SQLiteAnchorOutbox(tmp_path / "local.db")
    item = envelope()
    queued = outbox.enqueue(item, signed(item))
    result = outbox.sync_one(
        queued["checkpoint_sha256"], remote(tmp_path / "anchor.db"),
        anchor_public_keys=keys(),
    )
    assert result["state"] == "anchored"
    assert result["attempts"] == 1
    assert result["receipt"]["sequence"] == 1
    assert result["receipt_signature"] is not None
    assert result["last_error"] is None


def test_timeout_after_remote_acceptance_is_retried_idempotently(tmp_path):
    outbox = SQLiteAnchorOutbox(tmp_path / "local.db")
    service = remote(tmp_path / "anchor.db")
    item = envelope()
    queued = outbox.enqueue(item, signed(item))

    class AcceptThenTimeout:
        def __init__(self):
            self.calls = 0

        def submit_checkpoint(self, checkpoint, producer_signature):
            self.calls += 1
            response = service.submit_checkpoint(checkpoint, producer_signature)
            if self.calls == 1:
                raise TimeoutError("receipt delivery lost after remote acceptance")
            return response

    adapter = AcceptThenTimeout()
    first = outbox.sync_one(
        queued["checkpoint_sha256"], adapter, anchor_public_keys=keys()
    )
    assert first["state"] == "anchor_pending"
    assert first["attempts"] == 1
    assert "TimeoutError" in first["last_error"]

    second = outbox.sync_one(
        queued["checkpoint_sha256"], adapter, anchor_public_keys=keys()
    )
    assert second["state"] == "anchored"
    assert second["attempts"] == 2
    assert second["last_error"] is None


def test_invalid_or_untrusted_receipt_fails_closed(tmp_path):
    outbox = SQLiteAnchorOutbox(tmp_path / "local.db")
    service = remote(tmp_path / "anchor.db")
    item = envelope()
    queued = outbox.enqueue(item, signed(item))

    class TamperedReceipt:
        def submit_checkpoint(self, checkpoint, producer_signature):
            response = service.submit_checkpoint(checkpoint, producer_signature)
            response["signature_hex"] = "00" * 64
            return response

    result = outbox.sync_one(
        queued["checkpoint_sha256"], TamperedReceipt(), anchor_public_keys=keys()
    )
    assert result["state"] == "anchor_conflict"
    assert "signature" in result["last_error"]


def test_transport_failure_remains_pending_for_retry(tmp_path):
    outbox = SQLiteAnchorOutbox(tmp_path / "local.db")
    item = envelope()
    queued = outbox.enqueue(item, signed(item))

    class Offline:
        def submit_checkpoint(self, checkpoint, producer_signature):
            raise ConnectionError("anchor service unavailable")

    result = outbox.sync_one(
        queued["checkpoint_sha256"], Offline(), anchor_public_keys=keys()
    )
    assert result["state"] == "anchor_pending"
    assert result["attempts"] == 1
    assert "ConnectionError" in result["last_error"]
    assert len(outbox.list_pending()) == 1


def test_unknown_anchor_key_is_a_conflict(tmp_path):
    outbox = SQLiteAnchorOutbox(tmp_path / "local.db")
    item = envelope()
    queued = outbox.enqueue(item, signed(item))
    result = outbox.sync_one(
        queued["checkpoint_sha256"], remote(tmp_path / "anchor.db"),
        anchor_public_keys={},
    )
    assert result["state"] == "anchor_conflict"
    assert "unknown anchor key" in result["last_error"]


def test_anchored_item_is_not_submitted_again(tmp_path):
    outbox = SQLiteAnchorOutbox(tmp_path / "local.db")
    item = envelope()
    queued = outbox.enqueue(item, signed(item))
    service = remote(tmp_path / "anchor.db")
    outbox.sync_one(queued["checkpoint_sha256"], service, anchor_public_keys=keys())

    class MustNotRun:
        def submit_checkpoint(self, checkpoint, producer_signature):
            raise AssertionError("anchored checkpoint must not be resubmitted")

    result = outbox.sync_one(
        queued["checkpoint_sha256"], MustNotRun(), anchor_public_keys=keys()
    )
    assert result["state"] == "anchored"
    assert result["attempts"] == 1



def test_conflict_state_cannot_be_downgraded_to_pending(tmp_path):
    outbox = SQLiteAnchorOutbox(tmp_path / "local.db")
    item = envelope()
    queued = outbox.enqueue(item, signed(item))
    digest = queued["checkpoint_sha256"]
    outbox._update_failure(digest, conflict=True, error="receipt signature rejected")
    outbox._update_failure(digest, conflict=False, error="late transport error")
    current = outbox.get(digest)
    assert current["state"] == "anchor_conflict"
    assert current["last_error"] == "receipt signature rejected"



def test_plain_in_memory_database_is_rejected(tmp_path):
    with pytest.raises(ValueError, match="file-backed database"):
        SQLiteAnchorOutbox(":memory:")
