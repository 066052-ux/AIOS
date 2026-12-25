from kee.discovery_evaluation import evaluate_discovery_run
from kee.storage import SQLiteKnowledgeStore
import pytest

def sample():
    return {"status":"completed","algorithm_version":"0.32.0","problem":{"structured_problem":"检索牛顿第二定律"},"retrieval":{"retrieval":{"results":[{"canonical_id":"f1"}]}},"knowledge_graph":{"edge_count":1,"conflicts":[]},"research_gaps":[],"trace":{"input_sha256":"a"*64}}

def test_metrics_and_missing_sections():
    r=evaluate_discovery_run(sample())
    assert r["status"]=="qualified" and r["metrics"]["retrieved_record_count"]==1
    assert r["missing_section_count"]==1 and r["sections"][1]["status"]=="not_provided"

def test_complete_reports():
    r=evaluate_discovery_run(sample(),retrieval_evaluation={"status":"evaluated","metrics":{"recall_at_k":0.8}},specialist_reports={"evidence":{"status":"completed"}})
    assert r["status"]=="evaluated" and r["sections"][1]["metrics"]["recall_at_k"]==0.8

def test_conflict_and_gap_preserved():
    d=sample(); d["knowledge_graph"]["conflicts"]=[{"relation":"contradicts"}]; d["research_gaps"]=["补充来源"]
    r=evaluate_discovery_run(d,retrieval_evaluation={"status":"evaluated"})
    assert r["status"]=="qualified" and r["metrics"]["conflict_count"]==1 and len(r["issues"])==2

def test_failed_specialist():
    r=evaluate_discovery_run(sample(),retrieval_evaluation={"status":"evaluated"},specialist_reports={"validation":{"status":"failed"}})
    assert r["status"]=="evaluation_failed" and r["failed_section_count"]==1

def test_opt_in_sqlite_ledger(tmp_path):
    store=SQLiteKnowledgeStore(tmp_path/"kee.sqlite3")
    r=evaluate_discovery_run(sample(),retrieval_evaluation={"status":"evaluated"},run_id="run-m034-1",recorded_at="2026-12-25T00:00:00Z",store=store)
    assert r["persistence"]["status"]=="appended" and store.verify_runs()["status"]=="chain_valid"
    assert store.counts()["inference_runs"]==1

def test_store_requires_metadata():
    with pytest.raises(ValueError,match="run_id is required"): evaluate_discovery_run(sample(),store=object())

def test_invalid_report():
    with pytest.raises(ValueError,match="discovery_report must be an object"): evaluate_discovery_run([])
