from kee.agent_runtime import SQLiteRuntimeAuditStore
from benchmarks.benchmark_runtime_audit import integrity_check, verify_hash_chain_only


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

    import sqlite3
    with sqlite3.connect(database) as connection:
        connection.execute(
            "UPDATE kee_runtime_audit SET event_json = ? WHERE event_id = 1",
            ('{"event":"tampered"}',),
        )

    assert integrity_check(database) == "ok"
    result = verify_hash_chain_only(database)
    assert result["valid"] is False
    assert result["reason"] == "event_hash_mismatch"
