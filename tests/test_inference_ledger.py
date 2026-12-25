import pytest

from kee.inference_ledger import InferenceLedger, GENESIS


def add(ledger, run_id, output, *, version="0.1", input_snapshot=None):
    return ledger.append_run(
        run_id=run_id,
        query="sample question",
        input_snapshot=input_snapshot or {"question": "sample"},
        output_snapshot=output,
        algorithm_versions={"orchestrator": version},
        recorded_at="2026-12-25T00:00:00Z",
    )


def test_append_hash_chain_and_verify():
    ledger = InferenceLedger()
    first = add(ledger, "r1", {"status": "provisional"})
    second = add(ledger, "r2", {"status": "qualified"})
    assert first["previous_entry_sha256"] == GENESIS
    assert second["previous_entry_sha256"] == first["entry_sha256"]
    assert ledger.verify_chain()["status"] == "chain_valid"
    assert ledger.verify_chain()["entry_count"] == 2


def test_compare_runs_explains_output_and_provenance_differences():
    ledger = InferenceLedger()
    add(ledger, "r1", {"status": "provisional", "score": 0.4})
    ledger.append_run(
        run_id="r2", query="sample question", input_snapshot={"question": "revised"},
        output_snapshot={"status": "qualified", "score": 0.7, "reason": "new evidence"},
        algorithm_versions={"orchestrator": "0.2"},
        evidence_snapshot_sha256="a" * 64, recorded_at="2026-12-25T01:00:00Z")
    result = ledger.compare_runs("r1", "r2")
    assert result["status"] == "conclusion_changed"
    assert {x["field"] for x in result["output_changes"]} == {"reason", "score", "status"}
    assert result["provenance_changes"]["input_changed"] is True
    assert result["algorithm_version_changes"]["orchestrator"]["after"] == "0.2"


def test_identical_output_is_reported_unchanged():
    ledger = InferenceLedger()
    add(ledger, "r1", {"answer": 42})
    add(ledger, "r2", {"answer": 42}, version="0.2")
    result = ledger.compare_runs("r1", "r2")
    assert result["status"] == "conclusion_unchanged"
    assert result["algorithm_version_changes"]


def test_tampering_is_detected():
    ledger = InferenceLedger()
    add(ledger, "r1", {"answer": 1})
    ledger._entries[0]["output_snapshot"]["answer"] = 2
    result = ledger.verify_chain()
    assert result["status"] == "integrity_failure"
    assert result["reason"] == "output_snapshot_hash_mismatch"


def test_duplicate_ids_missing_runs_and_invalid_digests_rejected():
    ledger = InferenceLedger()
    add(ledger, "r1", {"answer": 1})
    with pytest.raises(ValueError, match="unique"):
        add(ledger, "r1", {"answer": 2})
    with pytest.raises(ValueError, match="both run IDs"):
        ledger.compare_runs("r1", "missing")
    with pytest.raises(ValueError, match="SHA-256"):
        ledger.append_run(run_id="r2", query="q", input_snapshot={}, output_snapshot={},
                          algorithm_versions={"m": "1"}, evidence_snapshot_sha256="bad",
                          recorded_at="now")
