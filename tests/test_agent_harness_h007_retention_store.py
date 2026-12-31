from datetime import datetime, timedelta, timezone
import multiprocessing

import pytest

from aios_harness.audit_outbox import AuditDispatcher, AuditEnvelope, AuditEventConflict, SQLiteAuditOutbox
from aios_harness.audit_retention_store import (
    AuditRetentionStoreError,
    SQLiteAuditRetentionStore,
)


def _deliver(outbox, event_id, at):
    outbox.enqueue(AuditEnvelope(
        event_id, "tool.completed", at,
        {"component": "tool_gateway", "outcome": "succeeded"},
    ))
    return AuditDispatcher(
        outbox, _AcceptingSink(), worker_id="retention-test",
        clock=lambda: at + timedelta(seconds=1),
    ).dispatch_once()


class _AcceptingSink:
    def deliver(self, envelope):
        return None


def test_purge_preview_is_non_destructive_and_unknown_hold_fails_closed(tmp_path):
    outbox = SQLiteAuditOutbox(str(tmp_path / "retention.db"))
    store = SQLiteAuditRetentionStore(outbox)
    t0 = datetime.now(timezone.utc)
    _deliver(outbox, "audit:retention:clear", t0)
    _deliver(outbox, "audit:retention:held", t0)
    _deliver(outbox, "audit:retention:unknown", t0)
    store.set_legal_hold(
        "audit:retention:clear", held=False,
        actor_code="retention_operator", reason_code="policy_reviewed",
        at=t0 + timedelta(seconds=2),
    )
    store.set_legal_hold(
        "audit:retention:held", held=True,
        actor_code="legal_operator", reason_code="litigation_hold",
        at=t0 + timedelta(seconds=2),
    )

    preview = store.preview_purge(now=t0 + timedelta(seconds=10), retention_seconds=5)
    assert preview.eligible_count == 1
    assert preview.held_count == 1
    assert preview.unknown_hold_count == 1
    assert outbox.status().delivered == 3


def test_purge_deletes_only_expired_delivered_events_with_explicit_clear_hold(tmp_path):
    outbox = SQLiteAuditOutbox(str(tmp_path / "retention-purge.db"))
    store = SQLiteAuditRetentionStore(outbox)
    t0 = datetime.now(timezone.utc)
    _deliver(outbox, "audit:purge:clear", t0)
    _deliver(outbox, "audit:purge:held", t0)
    _deliver(outbox, "audit:purge:unknown", t0)
    store.set_legal_hold(
        "audit:purge:clear", held=False,
        actor_code="retention_operator", reason_code="no_hold_confirmed",
        at=t0 + timedelta(seconds=2),
    )
    store.set_legal_hold(
        "audit:purge:held", held=True,
        actor_code="legal_operator", reason_code="active_case",
        at=t0 + timedelta(seconds=2),
    )

    report = store.purge_expired(now=t0 + timedelta(seconds=10), retention_seconds=5)
    assert report.purged_count == 1
    assert report.held_count == 1
    assert report.unknown_hold_count == 1
    assert outbox.status().delivered == 2

    with outbox._db() as db:
        tombstone = db.execute(
            "SELECT reason_code FROM aios_audit_purge_tombstones WHERE event_id=?",
            ("audit:purge:clear",),
        ).fetchone()
        history = db.execute(
            "SELECT COUNT(*) FROM aios_audit_legal_hold_history WHERE event_id=?",
            ("audit:purge:clear",),
        ).fetchone()[0]
    assert tombstone["reason_code"] == "retention_expired"
    assert history == 1


def test_purged_event_id_cannot_be_reused_or_placed_on_hold(tmp_path):
    outbox = SQLiteAuditOutbox(str(tmp_path / "retention-tombstone.db"))
    store = SQLiteAuditRetentionStore(outbox)
    t0 = datetime.now(timezone.utc)
    event = AuditEnvelope(
        "audit:purge:immutable", "tool.completed", t0,
        {"component": "tool_gateway", "outcome": "succeeded"},
    )
    outbox.enqueue(event)
    AuditDispatcher(
        outbox, _AcceptingSink(), worker_id="retention-test",
        clock=lambda: t0 + timedelta(seconds=1),
    ).dispatch_once()
    store.set_legal_hold(
        event.event_id, held=False, actor_code="operator",
        reason_code="cleared", at=t0 + timedelta(seconds=2),
    )
    store.purge_expired(now=t0 + timedelta(seconds=10), retention_seconds=5)

    with pytest.raises(AuditEventConflict, match="already been purged"):
        outbox.enqueue(event)
    with pytest.raises(AuditRetentionStoreError, match="purged event"):
        store.set_legal_hold(
            event.event_id, held=True, actor_code="legal_operator",
            reason_code="late_hold", at=t0 + timedelta(seconds=11),
        )


def test_nonterminal_or_unexpired_events_are_not_purged(tmp_path):
    outbox = SQLiteAuditOutbox(str(tmp_path / "retention-boundary.db"))
    store = SQLiteAuditRetentionStore(outbox)
    t0 = datetime.now(timezone.utc)
    outbox.enqueue(AuditEnvelope(
        "audit:retention:pending", "tool.completed", t0,
        {"component": "tool_gateway", "outcome": "succeeded"},
    ))
    _deliver(outbox, "audit:retention:recent", t0 + timedelta(seconds=20))
    store.set_legal_hold(
        "audit:retention:recent", held=False, actor_code="operator",
        reason_code="no_hold", at=t0 + timedelta(seconds=22),
    )

    report = store.purge_expired(now=t0 + timedelta(seconds=23), retention_seconds=5)
    assert report.purged_count == 0
    assert outbox.status().pending == 1
    assert outbox.status().delivered == 1


def test_retention_store_rejects_invalid_policy_and_batch_limit(tmp_path):
    outbox = SQLiteAuditOutbox(str(tmp_path / "retention-invalid.db"))
    store = SQLiteAuditRetentionStore(outbox)
    now = datetime.now(timezone.utc)
    with pytest.raises(ValueError, match="finite and positive"):
        store.preview_purge(now=now, retention_seconds=float("nan"))
    with pytest.raises(ValueError, match="limit"):
        store.purge_expired(now=now, retention_seconds=10, limit=0)



def _concurrent_hold_or_purge(database, event_id, operation, start_event, results, now_iso):
    outbox = SQLiteAuditOutbox(database)
    store = SQLiteAuditRetentionStore(outbox)
    now = datetime.fromisoformat(now_iso)
    start_event.wait(10)
    try:
        if operation == "hold":
            store.set_legal_hold(
                event_id, held=True, actor_code="legal_operator",
                reason_code="concurrent_hold", at=now,
            )
            results.put(("hold", "committed"))
        else:
            report = store.purge_expired(
                now=now + timedelta(seconds=20), retention_seconds=5,
            )
            results.put(("purge", report.purged_count))
    except AuditRetentionStoreError:
        results.put((operation, "rejected_after_purge"))


def test_legal_hold_and_purge_serialize_across_processes(tmp_path):
    ctx = multiprocessing.get_context("spawn")
    database = str(tmp_path / "retention-race.db")
    outbox = SQLiteAuditOutbox(database)
    t0 = datetime.now(timezone.utc)
    _deliver(outbox, "audit:retention:race", t0)
    store = SQLiteAuditRetentionStore(outbox)
    store.set_legal_hold(
        "audit:retention:race", held=False, actor_code="retention_operator",
        reason_code="initially_clear", at=t0 + timedelta(seconds=2),
    )

    start_event = ctx.Event()
    results = ctx.Queue()
    processes = [
        ctx.Process(
            target=_concurrent_hold_or_purge,
            args=(database, "audit:retention:race", operation, start_event, results, t0.isoformat()),
        )
        for operation in ("hold", "purge")
    ]
    for process in processes:
        process.start()
    start_event.set()
    observed = [results.get(timeout=20), results.get(timeout=20)]
    for process in processes:
        process.join(20)
        assert process.exitcode == 0
    assert {item[0] for item in observed} == {"hold", "purge"}

    with outbox._db() as db:
        exists = db.execute(
            "SELECT 1 FROM aios_audit_outbox WHERE event_id=?",
            ("audit:retention:race",),
        ).fetchone() is not None
        tombstoned = db.execute(
            "SELECT 1 FROM aios_audit_purge_tombstones WHERE event_id=?",
            ("audit:retention:race",),
        ).fetchone() is not None
        hold = db.execute(
            "SELECT hold_state FROM aios_audit_legal_hold WHERE event_id=?",
            ("audit:retention:race",),
        ).fetchone()

    if ("hold", "committed") in observed:
        assert exists is True
        assert tombstoned is False
        assert hold["hold_state"] == "held"
    else:
        assert ("hold", "rejected_after_purge") in observed
        assert exists is False
        assert tombstoned is True
        # The earlier explicit clear decision remains in the append-only hold ledger;
        # the rejected late hold must not rewrite it after the event was purged.
        assert hold["hold_state"] == "clear"



def test_purge_transaction_rolls_back_tombstone_when_delete_fails(tmp_path):
    outbox = SQLiteAuditOutbox(str(tmp_path / "retention-rollback.db"))
    store = SQLiteAuditRetentionStore(outbox)
    t0 = datetime.now(timezone.utc)
    _deliver(outbox, "audit:retention:rollback", t0)
    store.set_legal_hold(
        "audit:retention:rollback", held=False, actor_code="retention_operator",
        reason_code="clear_for_retention", at=t0 + timedelta(seconds=2),
    )
    with outbox._db() as db:
        db.execute("""
            CREATE TRIGGER reject_audit_purge
            BEFORE DELETE ON aios_audit_outbox
            WHEN OLD.event_id='audit:retention:rollback'
            BEGIN SELECT RAISE(ABORT, 'simulated storage failure'); END;
        """)

    with pytest.raises(Exception, match="simulated storage failure"):
        store.purge_expired(now=t0 + timedelta(seconds=10), retention_seconds=5)

    with outbox._db() as db:
        event_exists = db.execute(
            "SELECT 1 FROM aios_audit_outbox WHERE event_id=?",
            ("audit:retention:rollback",),
        ).fetchone() is not None
        tombstone_exists = db.execute(
            "SELECT 1 FROM aios_audit_purge_tombstones WHERE event_id=?",
            ("audit:retention:rollback",),
        ).fetchone() is not None
    assert event_exists is True
    assert tombstone_exists is False



def test_outbox_schema_v1_upgrades_without_losing_existing_events(tmp_path):
    database = str(tmp_path / "retention-schema-upgrade.db")
    outbox = SQLiteAuditOutbox(database)
    now = datetime.now(timezone.utc)
    outbox.enqueue(AuditEnvelope(
        "audit:migration:preserve", "tool.completed", now,
        {"component": "tool_gateway", "outcome": "succeeded"},
    ))
    with outbox._db() as db:
        db.execute("DROP TABLE aios_audit_purge_tombstones")
        db.execute("PRAGMA user_version=1")

    upgraded = SQLiteAuditOutbox(database)
    with upgraded._db() as db:
        version = db.execute("PRAGMA user_version").fetchone()[0]
        tombstones = db.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='aios_audit_purge_tombstones'"
        ).fetchone()
        preserved = db.execute(
            "SELECT event_type FROM aios_audit_outbox WHERE event_id=?",
            ("audit:migration:preserve",),
        ).fetchone()

    assert version == 2
    assert tombstones is not None
    assert preserved["event_type"] == "tool.completed"
