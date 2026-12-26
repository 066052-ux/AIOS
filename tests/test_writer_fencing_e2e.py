import sqlite3

import pytest

from kee.recovery_coordination import (
    DRCoordinationPending, SQLiteDrillLedger, coordinate_disaster_recovery,
)
from kee.writer_fencing import SQLiteWriterFenceStore
from kee.writer_fencing_e2e import WriterFenceE2EAdapter

NOW_EPOCH = 1_798_272_000
TENANT = "tenant-e2e"
STREAM = "stream-e2e"
DRILL = "drill-e2e"
WRITERS = ("writer-a", "writer-b")
DIGEST = "a" * 64


class FakeTokenAuthority:
    """Test-only monotonic token provider; not a distributed authority."""

    def __init__(self):
        self.current = 0
        self.unavailable = False

    def issue(self, **scope):
        if self.unavailable:
            raise TimeoutError("fake authority unavailable")
        self.current += 1
        return self.current

    def is_current(self, *, token, **scope):
        if self.unavailable:
            raise TimeoutError("fake authority unavailable")
        return token == self.current


def make_stores():
    return {
        writer: SQLiteWriterFenceStore(
            sqlite3.connect(":memory:", check_same_thread=False)
        )
        for writer in WRITERS
    }


def make_adapter(stores=None, authority=None):
    authority = authority or FakeTokenAuthority()
    adapter = WriterFenceE2EAdapter(
        writer_stores=stores or make_stores(),
        issue_token=authority.issue,
        token_is_current=authority.is_current,
        accepted_at="2026-12-26T00:00:00Z",
    )
    return adapter, authority


def run_drill(adapter, *, mode="execute", executor=None, ledger=None, **overrides):
    regions = [
        {"region_id": "region-a", "health": "unavailable",
         "observed_at_epoch": NOW_EPOCH - 5, "expires_at_epoch": NOW_EPOCH + 60},
        {"region_id": "region-b", "health": "healthy",
         "active_writer_regions": ["region-a"],
         "observed_at_epoch": NOW_EPOCH - 5, "expires_at_epoch": NOW_EPOCH + 60},
    ]
    replicas = [
        {"replica_id": "replica-a", "region_id": "region-b", "state_digest": DIGEST},
        {"replica_id": "replica-b", "region_id": "region-b", "state_digest": DIGEST},
    ]
    state = {"digest": DIGEST}
    selected_executor = executor or adapter.execute
    def executor_with_state(**request):
        result = selected_executor(**request)
        if isinstance(result, dict) and result.get("status") == "completed":
            state["digest"] = result.get("post_state_digest", state["digest"])
        return result

    kwargs = dict(
        ledger=ledger or SQLiteDrillLedger(sqlite3.connect(":memory:", check_same_thread=False)),
        drill_id=DRILL, tenant_ref=TENANT, stream_ref=STREAM,
        source_region="region-a", target_region="region-b",
        expected_state_digest=DIGEST, region_evidence=regions,
        replica_evidence=replicas, required_replica_quorum=2,
        approvals=[{"approver_id": "approver-a", "proof": "a"},
                   {"approver_id": "approver-b", "proof": "b"}],
        operator_id="operator-1", now="2026-12-26T00:00:00Z", mode=mode,
        verify_region=lambda **kw: True, verify_replica=lambda **kw: True,
        verify_approvals=lambda **kw: True,
        state_reader=lambda **kw: state["digest"],
        failover_executor=executor_with_state,
        rto_target_seconds=30, rpo_target_seconds=10,
        trusted_now_epoch=NOW_EPOCH, region_evidence_max_age_seconds=30,
        allowed_clock_skew_seconds=2,
        fencing_token_issuer=adapter.issue_token,
        verify_fencing_token=adapter.verify_token,
        required_writer_targets=list(WRITERS),
        verify_writer_fencing_receipts=adapter.verify_receipts,
    )
    kwargs.update(overrides)
    return coordinate_disaster_recovery(**kwargs), kwargs["ledger"]


def test_end_to_end_failover_advances_every_writer_and_rejects_old_primary():
    stores = make_stores()
    # Simulate the former primary's previously accepted token on every writer.
    for writer, store in stores.items():
        assert store.advance(tenant_ref=TENANT, stream_ref=STREAM, writer_id=writer,
            fencing_token=1, drill_id="old-drill", accepted_at="before")
    authority = FakeTokenAuthority()
    authority.current = 1
    adapter, _ = make_adapter(stores, authority)
    result, _ = run_drill(adapter)
    assert result["status"] == "completed"
    assert result["execution_performed"] is True
    assert authority.current == 2
    for writer, store in stores.items():
        assert store.highest_token(tenant_ref=TENANT, stream_ref=STREAM, writer_id=writer) == 2
        assert store.authorize_write(tenant_ref=TENANT, stream_ref=STREAM, writer_id=writer,
            fencing_token=2, drill_id=DRILL)
        assert not store.authorize_write(tenant_ref=TENANT, stream_ref=STREAM, writer_id=writer,
            fencing_token=1, drill_id="old-drill")


def test_one_writer_cannot_advance_leaves_drill_unknown_and_claimed():
    stores = make_stores()
    assert stores["writer-b"].advance(tenant_ref=TENANT, stream_ref=STREAM,
        writer_id="writer-b", fencing_token=99, drill_id="newer-drill", accepted_at="later")
    adapter, _ = make_adapter(stores)
    ledger = SQLiteDrillLedger(sqlite3.connect(":memory:", check_same_thread=False))
    with pytest.raises(DRCoordinationPending, match="automatic retry prohibited"):
        run_drill(adapter, ledger=ledger)
    assert ledger.get_drill(DRILL)["status"] == "unknown"
    assert not ledger.claim_once(drill_id="retry", tenant_ref=TENANT, stream_ref=STREAM,
        request_digest="b" * 64, mode="execute", now="later")
    assert stores["writer-a"].highest_token(tenant_ref=TENANT, stream_ref=STREAM,
        writer_id="writer-a") == 1
    assert stores["writer-b"].highest_token(tenant_ref=TENANT, stream_ref=STREAM,
        writer_id="writer-b") == 99


def test_writer_state_drift_after_execution_invalidates_receipt_and_retains_claim():
    stores = make_stores()
    adapter, _ = make_adapter(stores)

    def stale_after_execute(**kwargs):
        result = adapter.execute(**kwargs)
        assert stores["writer-a"].advance(tenant_ref=TENANT, stream_ref=STREAM,
            writer_id="writer-a", fencing_token=2, drill_id="unexpected-drill",
            accepted_at="later")
        return result

    ledger = SQLiteDrillLedger(sqlite3.connect(":memory:", check_same_thread=False))
    with pytest.raises(DRCoordinationPending, match="could not be independently authenticated"):
        run_drill(adapter, executor=stale_after_execute, ledger=ledger)
    assert ledger.get_drill(DRILL)["status"] == "unknown"


@pytest.mark.parametrize("mutation", ["partial", "duplicate", "scope"])
def test_bad_receipt_inventory_or_scope_is_unknown(mutation):
    adapter, _ = make_adapter()
    def malformed(**kwargs):
        result = adapter.execute(**kwargs)
        receipts = list(result["writer_fencing_receipts"])
        if mutation == "partial":
            receipts.pop()
        elif mutation == "duplicate":
            receipts[1] = dict(receipts[0])
        else:
            receipts[0] = {**receipts[0], "stream_ref": "wrong-stream"}
            # Recompute the checksum so the coordinator's scope check is the rejecting layer.
            import hashlib, json
            payload = {k: v for k, v in receipts[0].items()
                       if k != "reference_receipt_digest"}
            receipts[0]["reference_receipt_digest"] = hashlib.sha256(
                json.dumps(payload, sort_keys=True, separators=(",", ":"),
                           ensure_ascii=False, allow_nan=False).encode()
            ).hexdigest()
        return {**result, "writer_fencing_receipts": receipts}

    expected = "inventory incomplete or duplicated" if mutation in {"partial", "duplicate"} else "scope/token mismatch"
    ledger = SQLiteDrillLedger(sqlite3.connect(":memory:", check_same_thread=False))
    with pytest.raises(DRCoordinationPending, match=expected):
        run_drill(adapter, executor=malformed, ledger=ledger)
    assert ledger.get_drill(DRILL)["status"] == "unknown"


def test_writer_store_outage_leaves_ambiguous_execution_unknown():
    stores = make_stores()
    def outage(**kwargs):
        raise OSError("local writer store unavailable")
    stores["writer-b"].advance = outage
    adapter, _ = make_adapter(stores)
    ledger = SQLiteDrillLedger(sqlite3.connect(":memory:", check_same_thread=False))
    with pytest.raises(DRCoordinationPending, match="automatic retry prohibited"):
        run_drill(adapter, ledger=ledger)
    assert ledger.get_drill(DRILL)["status"] == "unknown"


def test_token_authority_outage_fails_closed_before_executor():
    adapter, authority = make_adapter()
    authority.unavailable = True
    def forbidden(**kwargs):
        raise AssertionError("executor must not run without token authority")
    with pytest.raises(DRCoordinationPending, match="fencing-token authority unavailable"):
        run_drill(adapter, executor=forbidden)


def test_simulation_does_not_allocate_or_advance_any_writer_token():
    stores = make_stores()
    adapter, authority = make_adapter(stores)
    result, _ = run_drill(adapter, mode="simulation")
    assert result["status"] == "simulated"
    assert authority.current == 0
    assert all(store.highest_token(tenant_ref=TENANT, stream_ref=STREAM,
        writer_id=writer) == 0 for writer, store in stores.items())


def test_old_primary_is_rejected_after_new_token_accepted():
    stores = make_stores()
    for writer, store in stores.items():
        assert store.advance(tenant_ref=TENANT, stream_ref=STREAM, writer_id=writer,
            fencing_token=1, drill_id="old-primary", accepted_at="before")
    authority = FakeTokenAuthority()
    authority.current = 1
    adapter, _ = make_adapter(stores, authority)
    result, _ = run_drill(adapter)
    assert result["status"] == "completed"
    for writer, store in stores.items():
        assert not store.authorize_write(tenant_ref=TENANT, stream_ref=STREAM,
            writer_id=writer, fencing_token=1, drill_id="old-primary")
        assert store.authorize_write(tenant_ref=TENANT, stream_ref=STREAM,
            writer_id=writer, fencing_token=2, drill_id=DRILL)
