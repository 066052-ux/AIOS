import sqlite3

import pytest

from kee.writer_fencing import SQLiteWriterFenceStore, WriterFenceError


def make_store():
    return SQLiteWriterFenceStore(sqlite3.connect(":memory:", check_same_thread=False))


def advance(store, token, drill="drill-1", writer="writer-a", tenant="tenant-a", stream="stream-a"):
    return store.advance(
        tenant_ref=tenant, stream_ref=stream, writer_id=writer,
        fencing_token=token, drill_id=drill, accepted_at="2026-12-26T00:00:00Z",
    )


def authorize(store, token, drill="drill-1", writer="writer-a", tenant="tenant-a", stream="stream-a"):
    return store.authorize_write(
        tenant_ref=tenant, stream_ref=stream, writer_id=writer,
        fencing_token=token, drill_id=drill,
    )


def test_writer_accepts_first_token_and_authorizes_exact_scope():
    store = make_store()
    assert advance(store, 10)
    assert authorize(store, 10)
    assert not authorize(store, 9)
    assert not authorize(store, 10, drill="other-drill")


def test_writer_rejects_stale_token_after_advancing():
    store = make_store()
    assert advance(store, 10)
    assert advance(store, 11, drill="drill-2")
    assert store.highest_token(tenant_ref="tenant-a", stream_ref="stream-a", writer_id="writer-a") == 11
    assert not authorize(store, 10)
    assert authorize(store, 11, drill="drill-2")


def test_lower_or_equal_token_from_different_drill_is_rejected():
    store = make_store()
    assert advance(store, 12, drill="drill-1")
    assert not advance(store, 11, drill="drill-2")
    assert not advance(store, 12, drill="drill-2")
    assert store.event_count(tenant_ref="tenant-a", stream_ref="stream-a", writer_id="writer-a") == 1


def test_same_token_same_drill_is_idempotent():
    store = make_store()
    assert advance(store, 15, drill="drill-1")
    assert advance(store, 15, drill="drill-1")
    assert store.event_count(tenant_ref="tenant-a", stream_ref="stream-a", writer_id="writer-a") == 1


def test_fencing_state_isolated_by_tenant_stream_and_writer():
    store = make_store()
    assert advance(store, 20, tenant="tenant-a", stream="stream-a", writer="writer-a")
    assert not authorize(store, 20, tenant="tenant-b", stream="stream-a", writer="writer-a")
    assert not authorize(store, 20, tenant="tenant-a", stream="stream-b", writer="writer-a")
    assert not authorize(store, 20, tenant="tenant-a", stream="stream-a", writer="writer-b")
    assert advance(store, 3, tenant="tenant-a", stream="stream-a", writer="writer-b")
    assert authorize(store, 3, tenant="tenant-a", stream="stream-a", writer="writer-b")


@pytest.mark.parametrize("token", [0, -1, True, False, 1.5, "10", None])
def test_invalid_tokens_rejected(token):
    store = make_store()
    with pytest.raises(WriterFenceError, match="positive integer"):
        advance(store, token)


def test_append_only_event_history_rejects_mutation():
    store = make_store()
    assert advance(store, 30)
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        store.connection.execute("DELETE FROM writer_fence_events")
