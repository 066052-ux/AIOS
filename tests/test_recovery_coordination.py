import sqlite3
import pytest

from kee.recovery_coordination import (
    DRCoordinationError, DRCoordinationPending, SQLiteDrillLedger,
    coordinate_disaster_recovery,
)

NOW_EPOCH = 1_798_272_000


def make_ledger():
    return SQLiteDrillLedger(sqlite3.connect(":memory:", check_same_thread=False))


def base_kwargs(ledger, **overrides):
    regions = [
        {"region_id": "region-a", "health": "unavailable",
         "observed_at_epoch": NOW_EPOCH - 10, "expires_at_epoch": NOW_EPOCH + 50},
        {"region_id": "region-b", "health": "healthy",
         "active_writer_regions": ["region-a"],
         "observed_at_epoch": NOW_EPOCH - 10, "expires_at_epoch": NOW_EPOCH + 50},
    ]
    replicas = [
        {"replica_id": "replica-1", "region_id": "region-b", "state_digest": "a" * 64},
        {"replica_id": "replica-2", "region_id": "region-b", "state_digest": "a" * 64},
    ]
    values = dict(
        ledger=ledger, drill_id="drill-1", tenant_ref="tenant-a", stream_ref="stream-a",
        source_region="region-a", target_region="region-b",
        expected_state_digest="a" * 64, region_evidence=regions,
        replica_evidence=replicas, required_replica_quorum=2,
        approvals=[], operator_id="operator-1", now="2026-12-26T00:00:00Z",
        mode="simulation", verify_region=lambda **kw: True,
        verify_replica=lambda **kw: True, verify_approvals=lambda **kw: True,
        state_reader=lambda **kw: "a" * 64,
        failover_executor=None, rto_target_seconds=60, rpo_target_seconds=10,
        trusted_now_epoch=NOW_EPOCH, region_evidence_max_age_seconds=30,
        allowed_clock_skew_seconds=2,
        fencing_token_issuer=lambda **kw: 17,
        verify_fencing_token=lambda **kw: True,
    )
    values.update(overrides)
    return values


def test_simulation_never_invokes_executor_and_releases_stream_claim():
    ledger = make_ledger()
    def forbidden(**kwargs):
        raise AssertionError("simulation must not execute")
    result = coordinate_disaster_recovery(**base_kwargs(
        ledger, failover_executor=forbidden))
    assert result["status"] == "simulated"
    assert result["execution_performed"] is False
    assert ledger.get_drill("drill-1")["status"] == "simulated"
    assert ledger.verify_audit_chain()
    # A later drill for the same stream can be claimed after simulation.
    assert ledger.claim_once(drill_id="drill-2", tenant_ref="tenant-a",
        stream_ref="stream-a", request_digest="b" * 64, mode="simulation", now="later")


def test_duplicate_drill_id_rejected():
    ledger = make_ledger()
    kwargs = base_kwargs(ledger)
    coordinate_disaster_recovery(**kwargs)
    with pytest.raises(DRCoordinationError, match="duplicate drill"):
        coordinate_disaster_recovery(**kwargs)


def test_concurrent_active_stream_claim_rejected():
    ledger = make_ledger()
    assert ledger.claim_once(drill_id="first", tenant_ref="t", stream_ref="s",
        request_digest="a", mode="execute", now="now")
    assert not ledger.claim_once(drill_id="second", tenant_ref="t", stream_ref="s",
        request_digest="b", mode="execute", now="now")


def test_split_brain_writer_ownership_rejected_and_audited():
    ledger = make_ledger()
    kwargs = base_kwargs(ledger)
    kwargs["region_evidence"][1]["active_writer_regions"] = ["region-a", "region-b"]
    with pytest.raises(DRCoordinationError, match="split-brain"):
        coordinate_disaster_recovery(**kwargs)
    assert ledger.get_drill("drill-1")["status"] == "failed"
    assert ledger.verify_audit_chain()


def test_stale_or_mismatched_replica_rejected():
    ledger = make_ledger()
    kwargs = base_kwargs(ledger)
    kwargs["replica_evidence"][0]["state_digest"] = "f" * 64
    with pytest.raises(DRCoordinationError, match="digest mismatch"):
        coordinate_disaster_recovery(**kwargs)


def test_replica_quorum_enforced():
    ledger = make_ledger()
    kwargs = base_kwargs(ledger, replica_evidence=[
        {"replica_id": "replica-1", "region_id": "region-b", "state_digest": "a" * 64}
    ])
    with pytest.raises(DRCoordinationError, match="quorum"):
        coordinate_disaster_recovery(**kwargs)


def test_replica_provider_outage_fails_closed():
    ledger = make_ledger()
    def outage(**kwargs):
        raise TimeoutError()
    with pytest.raises(DRCoordinationPending, match="provider unavailable"):
        coordinate_disaster_recovery(**base_kwargs(ledger, mode="simulation",
            verify_replica=outage))
    assert ledger.get_drill("drill-1")["status"] == "failed"


def approvals():
    return [{"approver_id": "approver-a", "proof": "signed-a"},
            {"approver_id": "approver-b", "proof": "signed-b"}]


def execution_kwargs(ledger, **overrides):
    current = {"digest": "a" * 64}
    def reader(**kwargs):
        return current["digest"]
    def executor(**kwargs):
        current["digest"] = "b" * 64
        return {"status": "completed", "pre_state_digest": "a" * 64,
            "post_state_digest": "b" * 64, "outcome_ref": "receipt-1",
            "writer_fencing_receipts": [
                {"writer_id": writer_id, "tenant_ref": kwargs["tenant_ref"],
                 "stream_ref": kwargs["stream_ref"], "drill_id": kwargs["idempotency_key"].split(":")[-1],
                 "target_region": kwargs["target_region"],
                 "fencing_token": kwargs["fencing_token"], "signature": "signed-" + writer_id}
                for writer_id in ("writer-a", "writer-b")
            ],
            "rto_seconds": 25, "rpo_seconds": 3}
    values = base_kwargs(ledger, mode="execute", approvals=approvals(),
        state_reader=reader, failover_executor=executor,
        required_writer_targets=["writer-a", "writer-b"],
        verify_writer_fencing_receipts=lambda **kw: True)
    values.update(overrides)
    return values


def test_actual_failover_requires_two_distinct_non_operator_approvers():
    ledger = make_ledger()
    kwargs = execution_kwargs(ledger, approvals=[
        {"approver_id": "approver-a"}, {"approver_id": "operator-1"}])
    with pytest.raises(DRCoordinationError, match="non-operator"):
        coordinate_disaster_recovery(**kwargs)


def test_actual_failover_requires_verified_approval():
    ledger = make_ledger()
    with pytest.raises(DRCoordinationError, match="approval evidence rejected"):
        coordinate_disaster_recovery(**execution_kwargs(
            ledger, verify_approvals=lambda **kw: False))


def test_successful_failover_checks_post_state_and_records_slo():
    ledger = make_ledger()
    result = coordinate_disaster_recovery(**execution_kwargs(ledger))
    assert result["status"] == "completed"
    assert result["execution_performed"] is True
    assert result["operational_slo_status"] == "met"
    assert ledger.get_drill("drill-1")["status"] == "completed"
    assert ledger.verify_audit_chain()


def test_rto_rpo_breach_is_reported_without_corrupting_integrity():
    ledger = make_ledger()
    kwargs = execution_kwargs(ledger)
    original = kwargs["failover_executor"]
    def slow(**kw):
        result = original(**kw)
        return {**result, "rto_seconds": 120, "rpo_seconds": 20}
    kwargs["failover_executor"] = slow
    result = coordinate_disaster_recovery(**kwargs)
    assert result["status"] == "completed"
    assert result["rto_breached"] and result["rpo_breached"]
    assert result["operational_slo_status"] == "breached"


def test_executor_exception_leaves_unknown_and_retains_claim():
    ledger = make_ledger()
    def timeout(**kwargs):
        raise TimeoutError()
    with pytest.raises(DRCoordinationPending, match="automatic retry prohibited"):
        coordinate_disaster_recovery(**execution_kwargs(
            ledger, failover_executor=timeout))
    assert ledger.get_drill("drill-1")["status"] == "unknown"
    assert not ledger.claim_once(drill_id="drill-2", tenant_ref="tenant-a",
        stream_ref="stream-a", request_digest="b" * 64, mode="execute", now="later")


def test_state_drift_quarantines_before_executor():
    ledger = make_ledger()
    def forbidden(**kwargs):
        raise AssertionError("must not execute after state drift")
    with pytest.raises(DRCoordinationError, match="state drift"):
        coordinate_disaster_recovery(**execution_kwargs(
            ledger, state_reader=lambda **kw: "f" * 64,
            failover_executor=forbidden))
    assert ledger.get_drill("drill-1")["status"] == "quarantined"


def test_post_state_mismatch_quarantines():
    ledger = make_ledger()
    def bad_executor(**kwargs):
        return {"status": "completed", "pre_state_digest": "a" * 64,
            "post_state_digest": "b" * 64, "outcome_ref": "receipt",
            "writer_fencing_receipts": [
                {"writer_id": writer_id, "tenant_ref": kwargs["tenant_ref"],
                 "stream_ref": kwargs["stream_ref"], "drill_id": kwargs["idempotency_key"].split(":")[-1],
                 "target_region": kwargs["target_region"],
                 "fencing_token": kwargs["fencing_token"], "signature": "signed-" + writer_id}
                for writer_id in ("writer-a", "writer-b")
            ],
            "rto_seconds": 1, "rpo_seconds": 1}
    reads = {"count": 0}
    def drift_after_execution(**kwargs):
        reads["count"] += 1
        return "a" * 64 if reads["count"] == 1 else "c" * 64
    with pytest.raises(DRCoordinationError, match="post-failover state mismatch"):
        coordinate_disaster_recovery(**execution_kwargs(
            ledger, failover_executor=bad_executor,
            state_reader=drift_after_execution))
    assert ledger.get_drill("drill-1")["status"] == "quarantined"


def test_audit_chain_is_append_only():
    ledger = make_ledger()
    coordinate_disaster_recovery(**base_kwargs(ledger))
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        ledger.connection.execute("DELETE FROM dr_audit")


def test_stale_region_evidence_blocks_simulation_and_releases_claim():
    ledger = make_ledger()
    kwargs = base_kwargs(ledger)
    kwargs["region_evidence"][0]["observed_at_epoch"] = NOW_EPOCH - 100
    with pytest.raises(DRCoordinationError, match="freshness rejected.*stale"):
        coordinate_disaster_recovery(**kwargs)
    assert ledger.get_drill("drill-1")["status"] == "failed"
    assert ledger.verify_audit_chain()


def test_stale_region_evidence_never_reaches_executor():
    ledger = make_ledger()
    kwargs = execution_kwargs(ledger)
    kwargs["region_evidence"][1]["expires_at_epoch"] = NOW_EPOCH - 10
    def forbidden(**kw):
        raise AssertionError("stale evidence must block executor")
    kwargs["failover_executor"] = forbidden
    with pytest.raises(DRCoordinationError, match="freshness rejected.*expired"):
        coordinate_disaster_recovery(**kwargs)


def test_simulation_never_allocates_fencing_token():
    ledger = make_ledger()
    def forbidden(**kw):
        raise AssertionError("simulation must not allocate a fencing token")
    result = coordinate_disaster_recovery(**base_kwargs(
        ledger, fencing_token_issuer=forbidden))
    assert result["status"] == "simulated"
    assert result["execution_performed"] is False


def test_fencing_token_superseded_before_executor_quarantines():
    ledger = make_ledger()
    checks = {"count": 0}
    def current_then_stale(**kw):
        checks["count"] += 1
        return checks["count"] == 1
    def forbidden(**kw):
        raise AssertionError("superseded token must block executor")
    with pytest.raises(DRCoordinationError, match="fencing token superseded"):
        coordinate_disaster_recovery(**execution_kwargs(
            ledger, verify_fencing_token=current_then_stale,
            failover_executor=forbidden))
    assert checks["count"] == 2
    assert ledger.get_drill("drill-1")["status"] == "quarantined"


def test_executor_receipt_must_confirm_writer_side_fencing():
    ledger = make_ledger()
    def missing_fencing_receipt(**kw):
        return {"status": "completed", "pre_state_digest": "a" * 64,
            "post_state_digest": "b" * 64, "outcome_ref": "receipt",
            "rto_seconds": 1, "rpo_seconds": 1}
    with pytest.raises(DRCoordinationPending, match="writer-side fencing receipts unavailable"):
        coordinate_disaster_recovery(**execution_kwargs(
            ledger, failover_executor=missing_fencing_receipt))
    assert ledger.get_drill("drill-1")["status"] == "unknown"
    assert not ledger.claim_once(drill_id="drill-2", tenant_ref="tenant-a",
        stream_ref="stream-a", request_digest="c" * 64, mode="execute", now="later")


def test_fencing_authority_outage_fails_closed_before_execution():
    ledger = make_ledger()
    def unavailable(**kw):
        raise TimeoutError()
    def forbidden(**kw):
        raise AssertionError("no executor call without fencing authority")
    with pytest.raises(DRCoordinationPending, match="fencing-token authority unavailable"):
        coordinate_disaster_recovery(**execution_kwargs(
            ledger, fencing_token_issuer=unavailable, failover_executor=forbidden))
    assert ledger.get_drill("drill-1")["status"] == "failed"


def test_writer_fencing_receipts_must_cover_exact_write_target_inventory():
    ledger = make_ledger()
    kwargs = execution_kwargs(ledger)
    original = kwargs["failover_executor"]
    def incomplete(**kw):
        result = original(**kw)
        result["writer_fencing_receipts"] = result["writer_fencing_receipts"][:1]
        return result
    kwargs["failover_executor"] = incomplete
    with pytest.raises(DRCoordinationPending, match="inventory incomplete"):
        coordinate_disaster_recovery(**kwargs)
    assert ledger.get_drill("drill-1")["status"] == "unknown"


def test_writer_fencing_receipt_scope_and_token_are_bound():
    ledger = make_ledger()
    kwargs = execution_kwargs(ledger)
    original = kwargs["failover_executor"]
    def wrong_scope(**kw):
        result = original(**kw)
        result["writer_fencing_receipts"][0]["stream_ref"] = "other-stream"
        return result
    kwargs["failover_executor"] = wrong_scope
    with pytest.raises(DRCoordinationPending, match="scope/token mismatch"):
        coordinate_disaster_recovery(**kwargs)
    assert ledger.get_drill("drill-1")["status"] == "unknown"


def test_writer_fencing_receipt_signature_verifier_must_accept():
    ledger = make_ledger()
    with pytest.raises(DRCoordinationPending, match="could not be independently authenticated"):
        coordinate_disaster_recovery(**execution_kwargs(
            ledger, verify_writer_fencing_receipts=lambda **kw: False))
    assert ledger.get_drill("drill-1")["status"] == "unknown"


def test_writer_fencing_receipt_verifier_outage_retains_claim():
    ledger = make_ledger()
    def unavailable(**kw):
        raise TimeoutError()
    with pytest.raises(DRCoordinationPending, match="authentication unavailable"):
        coordinate_disaster_recovery(**execution_kwargs(
            ledger, verify_writer_fencing_receipts=unavailable))
    assert ledger.get_drill("drill-1")["status"] == "unknown"
    assert not ledger.claim_once(drill_id="drill-2", tenant_ref="tenant-a",
        stream_ref="stream-a", request_digest="c" * 64, mode="execute", now="later")
