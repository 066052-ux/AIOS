import importlib.util
from pathlib import Path
import sqlite3

from kee.agent_runtime import SQLiteRuntimeAuditStore


_SPEC = importlib.util.spec_from_file_location(
    "benchmark_runtime_audit",
    Path(__file__).parents[1] / "benchmarks" / "benchmark_runtime_audit.py",
)
assert _SPEC is not None and _SPEC.loader is not None
_BENCHMARK = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(_BENCHMARK)
integrity_check = _BENCHMARK.integrity_check
verify_hash_chain_only = _BENCHMARK.verify_hash_chain_only


def test_isolated_verifiers_match_production_audit_store(tmp_path):
    database = tmp_path / "audit.sqlite"
    store = SQLiteRuntimeAuditStore(database)
    store.append({"event": "one"}, idempotency_key="one")
    store.append({"event": "two"}, idempotency_key="two")

    isolated = verify_hash_chain_only(database)
    production = store.verify_chain()

    assert integrity_check(database) == "ok"
    assert isolated["valid"] is True
    assert isolated["events_checked"] == 2
    assert isolated["head_sha256"] == production["head_sha256"]


def test_hash_only_verifier_detects_event_tampering(tmp_path):
    database = tmp_path / "audit.sqlite"
    store = SQLiteRuntimeAuditStore(database)
    store.append({"event": "original"}, idempotency_key="one")

    with sqlite3.connect(database) as connection:
        connection.execute(
            "UPDATE kee_runtime_audit SET event_json = ? WHERE event_id = 1",
            ('{"event":"tampered"}',),
        )

    assert integrity_check(database) == "ok"
    result = verify_hash_chain_only(database)
    assert result["valid"] is False
    assert result["reason"] == "event_hash_mismatch"
