
import asyncio
import hashlib
from datetime import datetime, timedelta, timezone
import json
import sqlite3

import pytest

from kee.agent_runtime import (
    AgentRuntime, Capability, RuntimeDenied, SQLiteRuntimeAuditStore, TaskLifecycleApprovalStore,
    ToolDefinition, ToolRegistry,
)
from kee.task_executor import task_fingerprint
from kee.task_lifecycle import TaskLifecycleStore


@pytest.fixture
def anyio_backend():
    return "asyncio"


def make_task():
    return {
        "task_id": "task-1", "action": "inspect", "status": "proposed",
        "execution": "not_executed", "input": {"target": "record-1"},
    }


class Approvals:
    def __init__(self, approval):
        self.approval = approval
    def get_approval(self, task_id):
        return self.approval if self.approval.get("task_id") == task_id else None


class Policy:
    version = "policy-v1"
    def __init__(self, allowed=True):
        self.allowed = allowed
        self.calls = 0
    def authorize(self, **kwargs):
        self.calls += 1
        return self.allowed


def build_runtime(tmp_path, task, handler, *, allowed=True, approval_changes=None, timeout=1):
    expires = (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat()
    approval = {
        "task_id": task["task_id"], "approved": True, "approver": "reviewer",
        "task_sha256": task_fingerprint(task), "expires_at": expires,
        "policy_version": "policy-v1", "idempotency_key": "idem-1",
    }
    if approval_changes:
        approval.update(approval_changes)
    registry = ToolRegistry()
    registry.register(ToolDefinition(
        name="inspect",
        input_schema={"type": "object", "required": ["target"],
                      "properties": {"target": {"type": "string", "maxLength": 100}},
                      "additionalProperties": False},
        capability=Capability.READ, handler=handler, timeout_seconds=timeout,
    ))
    policy = Policy(allowed)
    audit = SQLiteRuntimeAuditStore(tmp_path / "audit.sqlite")
    runtime = AgentRuntime(registry=registry, approval_store=Approvals(approval),
                           policy=policy, audit_store=audit)
    now = datetime.now(timezone.utc).isoformat()
    return runtime, policy, audit, now


@pytest.mark.anyio
async def test_registered_approved_and_authorized_tool_executes(tmp_path):
    calls = []
    async def handler(task):
        calls.append(task)
        return {"ok": True}
    task = make_task()
    runtime, policy, audit, now = build_runtime(tmp_path, task, handler)
    result = await runtime.execute(task, actor="authenticated-user", request_id="r1", now=now)
    assert result["status"] == "executed"
    assert calls == [task]
    assert policy.calls == 2
    assert audit.verify_chain()["valid"] is True


@pytest.mark.anyio
async def test_unknown_tool_denied_without_handler_call(tmp_path):
    calls = []
    async def handler(task):
        calls.append(task)
    task = make_task()
    task["action"] = "not-registered"
    runtime, _, _, now = build_runtime(tmp_path, task, handler)
    with pytest.raises(RuntimeDenied, match="not registered"):
        await runtime.execute(task, actor="u", request_id="r", now=now)
    assert not calls


@pytest.mark.anyio
async def test_missing_or_stale_approval_denied(tmp_path):
    calls = []
    async def handler(task):
        calls.append(task)
    task = make_task()
    runtime, _, _, now = build_runtime(tmp_path, task, handler, approval_changes={"task_sha256": "0" * 64})
    with pytest.raises(RuntimeDenied, match="fingerprint"):
        await runtime.execute(task, actor="u", request_id="r", now=now)
    assert not calls


@pytest.mark.anyio
async def test_policy_denial_and_revocation_block_handler(tmp_path):
    calls = []
    async def handler(task):
        calls.append(task)
    task = make_task()
    runtime, policy, audit, now = build_runtime(tmp_path, task, handler)
    policy.authorize = lambda **kwargs: False
    with pytest.raises(RuntimeDenied, match="authorization"):
        await runtime.execute(task, actor="u", request_id="r", now=now)
    assert not calls


@pytest.mark.anyio
async def test_expired_approval_denied(tmp_path):
    calls = []
    async def handler(task):
        calls.append(task)
    task = make_task()
    runtime, _, _, now = build_runtime(
        tmp_path, task, handler,
        approval_changes={"expires_at": "2000-01-01T00:00:00Z"},
    )
    with pytest.raises(RuntimeDenied, match="expired"):
        await runtime.execute(task, actor="u", request_id="r", now=now)
    assert not calls


@pytest.mark.anyio
async def test_duplicate_idempotency_key_prevents_second_dispatch(tmp_path):
    calls = []
    async def handler(task):
        calls.append(task)
        return {"ok": True}
    task = make_task()
    runtime, _, _, now = build_runtime(tmp_path, task, handler)
    await runtime.execute(task, actor="u", request_id="r1", now=now)
    with pytest.raises(RuntimeDenied, match="duplicate"):
        await runtime.execute(task, actor="u", request_id="r2", now=now)
    assert len(calls) == 1


@pytest.mark.anyio
async def test_timeout_is_reported_and_not_retried(tmp_path):
    calls = []
    async def handler(task):
        calls.append(task)
        await asyncio.sleep(0.1)
        return {"ok": True}
    task = make_task()
    runtime, _, audit, now = build_runtime(tmp_path, task, handler, timeout=0.01)
    result = await runtime.execute(task, actor="u", request_id="r", now=now)
    assert result["status"] == "timed_out"
    assert len(calls) == 1
    assert audit.verify_chain()["valid"] is True


@pytest.mark.anyio
async def test_handler_exception_message_is_not_exposed(tmp_path):
    async def handler(task):
        raise RuntimeError("secret-token-should-not-leak")
    task = make_task()
    runtime, _, _, now = build_runtime(tmp_path, task, handler)
    result = await runtime.execute(task, actor="u", request_id="r", now=now)
    assert result["status"] == "failed"
    assert "secret-token" not in json.dumps(result)


@pytest.mark.anyio
async def test_invalid_tool_input_rejected(tmp_path):
    calls = []
    async def handler(task):
        calls.append(task)
    task = make_task()
    task["input"]["extra"] = "no"
    runtime, _, _, now = build_runtime(tmp_path, task, handler)
    with pytest.raises(RuntimeDenied, match="unknown fields"):
        await runtime.execute(task, actor="u", request_id="r", now=now)
    assert not calls


def test_audit_chain_detects_tampering(tmp_path):
    store = SQLiteRuntimeAuditStore(tmp_path / "audit.sqlite")
    store.append({"event": "one"})
    with sqlite3.connect(store.database) as db:
        db.execute("UPDATE kee_runtime_audit SET event_json='{}' WHERE event_id=1")
    assert store.verify_chain()["valid"] is False


def test_registry_rejects_sync_handlers_and_duplicate_names():
    registry = ToolRegistry()
    def sync_handler(task):
        return {}
    spec = ToolDefinition("inspect", {"type": "object"}, Capability.READ, sync_handler)
    with pytest.raises(ValueError, match="async"):
        registry.register(spec)

    async def handler(task):
        return {}
    registry.register(ToolDefinition("inspect", {"type": "object"}, Capability.READ, handler))
    with pytest.raises(ValueError, match="already registered"):
        registry.register(ToolDefinition("inspect", {"type": "object"}, Capability.READ, handler))

@pytest.mark.anyio
async def test_policy_revocation_between_checks_prevents_dispatch(tmp_path):
    calls = []
    async def handler(task):
        calls.append(task)
    task = make_task()
    runtime, policy, audit, now = build_runtime(tmp_path, task, handler)
    decisions = iter([True, False])
    policy.authorize = lambda **kwargs: next(decisions)
    result = await runtime.execute(task, actor="u", request_id="r", now=now)
    assert result["status"] == "blocked"
    assert not calls
    assert audit.verify_chain()["valid"] is True


@pytest.mark.anyio
async def test_denied_request_is_audited_without_task_payload(tmp_path):
    calls = []
    async def handler(task):
        calls.append(task)
    task = make_task()
    runtime, _, audit, now = build_runtime(tmp_path, task, handler, allowed=False)
    with pytest.raises(RuntimeDenied):
        await runtime.execute(task, actor="u", request_id="r", now=now)
    with sqlite3.connect(audit.database) as db:
        events = [json.loads(row[0]) for row in db.execute(
            "SELECT event_json FROM kee_runtime_audit ORDER BY event_id"
        )]
    assert events[-1]["event"] == "tool_denied"
    assert "input" not in events[-1]
    assert not calls

@pytest.mark.anyio
async def test_missing_idempotency_key_is_denied_before_handler(tmp_path):
    calls = []
    async def handler(task):
        calls.append(task)
    task = make_task()
    runtime, _, audit, now = build_runtime(
        tmp_path, task, handler, approval_changes={"idempotency_key": None}
    )
    with pytest.raises(RuntimeDenied, match="idempotency key"):
        await runtime.execute(task, actor="u", request_id="r", now=now)
    assert not calls
    assert audit.verify_chain()["valid"] is True

@pytest.mark.anyio
async def test_stale_policy_version_is_denied(tmp_path):
    calls = []
    async def handler(task):
        calls.append(task)
    task = make_task()
    runtime, _, audit, now = build_runtime(
        tmp_path, task, handler, approval_changes={"policy_version": "old-policy"}
    )
    with pytest.raises(RuntimeDenied, match="policy version"):
        await runtime.execute(task, actor="u", request_id="r", now=now)
    assert not calls
    assert audit.verify_chain()["valid"] is True

@pytest.mark.anyio
async def test_missing_task_id_is_denied_before_approval_lookup(tmp_path):
    calls = []
    async def handler(task):
        calls.append(task)
    task = make_task()
    task.pop("task_id")
    runtime, _, audit, now = build_runtime(tmp_path, make_task(), handler)
    with pytest.raises(RuntimeDenied, match="task_id"):
        await runtime.execute(task, actor="u", request_id="r", now=now)
    assert not calls
    assert audit.verify_chain()["valid"] is True


def _approved_lifecycle_store(tmp_path):
    task = make_task()
    store = TaskLifecycleStore(tmp_path / "approval-store.sqlite")
    store.submit_task(task, actor="submitter", occurred_at="2026-12-25T00:00:00Z")
    from kee.scheduler import KnowledgeEvolutionScheduler
    scheduler = KnowledgeEvolutionScheduler(store)
    scheduler.approve_task(
        task["task_id"],
        expected_task_sha256=task_fingerprint(task),
        approver="reviewer",
        approved_at="2026-12-25T00:01:00Z",
        expires_at="2026-12-26T00:00:00Z",
        policy_version="policy-v1",
        idempotency_key="approval-key",
    )
    return store, task


def test_lifecycle_approval_adapter_requires_valid_event_chain(tmp_path):
    store, task = _approved_lifecycle_store(tmp_path)
    adapter = TaskLifecycleApprovalStore(store)
    approval = adapter.get_approval(task["task_id"])
    assert approval["task_sha256"] == task_fingerprint(task)

    with sqlite3.connect(store.database) as db:
        db.execute(
            "UPDATE kee_task_events SET payload_json='{}' WHERE task_id=? AND event_type='approved'",
            (task["task_id"],),
        )
    assert TaskLifecycleApprovalStore(store).get_approval(task["task_id"]) is None


def test_lifecycle_approval_adapter_rejects_terminal_task_state(tmp_path):
    store, task = _approved_lifecycle_store(tmp_path)
    store.transition_task(
        task["task_id"], expected_state="approved", new_state="rejected",
        actor="reviewer", occurred_at="2026-12-25T00:02:00Z",
    )
    assert TaskLifecycleApprovalStore(store).get_approval(task["task_id"]) is None


def _create_legacy_runtime_audit_database(database):
    encoded = json.dumps(
        {"event": "legacy"}, ensure_ascii=False, sort_keys=True,
        separators=(",", ":"), allow_nan=False
    )
    previous = "0" * 64
    digest = hashlib.sha256((previous + encoded).encode("utf-8")).hexdigest()
    with sqlite3.connect(database) as db:
        db.execute("""CREATE TABLE kee_runtime_audit (
            event_id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_json TEXT NOT NULL,
            previous_sha256 TEXT NOT NULL,
            event_sha256 TEXT NOT NULL UNIQUE,
            idempotency_key TEXT UNIQUE
        )""")
        db.execute(
            "INSERT INTO kee_runtime_audit(event_json, previous_sha256, event_sha256, idempotency_key) "
            "VALUES (?, ?, ?, ?)", (encoded, previous, digest, "legacy-key")
        )


def test_runtime_audit_migration_preserves_legacy_events(tmp_path):
    database = tmp_path / "legacy-audit.sqlite"
    _create_legacy_runtime_audit_database(database)
    reopened = SQLiteRuntimeAuditStore(database)
    assert reopened.verify_chain()["valid"] is True
    assert reopened.verify_chain()["events_checked"] == 1
    with sqlite3.connect(database) as db:
        versions = db.execute(
            "SELECT version FROM kee_runtime_audit_schema_migrations ORDER BY version"
        ).fetchall()
        legacy_hash_version = db.execute(
            "SELECT hash_version FROM kee_runtime_audit WHERE event_id=1"
        ).fetchone()[0]
    assert versions == [(1,), (2,)]
    assert legacy_hash_version == 1
    reopened.append({"event": "new"}, idempotency_key="new-key")
    with sqlite3.connect(database) as db:
        new_hash_version = db.execute(
            "SELECT hash_version FROM kee_runtime_audit WHERE event_id=2"
        ).fetchone()[0]
    assert new_hash_version == 2


def test_runtime_audit_hash_chain_covers_idempotency_key(tmp_path):
    database = tmp_path / "audit-key-integrity.sqlite"
    store = SQLiteRuntimeAuditStore(database)
    store.append({"event": "started"}, idempotency_key="protected-key")
    assert store.verify_chain()["valid"] is True
    with sqlite3.connect(database) as db:
        db.execute(
            "UPDATE kee_runtime_audit SET idempotency_key='tampered-key' WHERE event_id=1"
        )
    result = store.verify_chain()
    assert result["valid"] is False
    assert result["reason"] == "event_hash_mismatch"


def test_runtime_audit_restore_migrates_legacy_backup(tmp_path):
    legacy_path = tmp_path / "legacy-backup.sqlite"
    _create_legacy_runtime_audit_database(legacy_path)
    target = SQLiteRuntimeAuditStore(tmp_path / "target.sqlite")
    target.append({"event": "old-target"})
    result = target.restore_from(legacy_path)
    assert result["events"] == 1
    assert target.verify_chain()["valid"] is True
    with sqlite3.connect(target.database) as db:
        versions = db.execute(
            "SELECT version FROM kee_runtime_audit_schema_migrations ORDER BY version"
        ).fetchall()
        hash_version = db.execute(
            "SELECT hash_version FROM kee_runtime_audit WHERE event_id=1"
        ).fetchone()[0]
    assert versions == [(1,), (2,)]
    assert hash_version == 1

def test_runtime_audit_rejects_future_schema_version(tmp_path):
    database = tmp_path / "future-audit.sqlite"
    store = SQLiteRuntimeAuditStore(database)
    with sqlite3.connect(database) as db:
        db.execute(
            "UPDATE kee_runtime_audit_schema_migrations SET version=3 WHERE version=2"
        )
    with pytest.raises(RuntimeError, match="newer than supported"):
        SQLiteRuntimeAuditStore(database)


def test_runtime_audit_backup_restore_preserves_chain_and_idempotency(tmp_path):
    source = SQLiteRuntimeAuditStore(tmp_path / "source-audit.sqlite")
    source.append({"event": "started"}, idempotency_key="once")
    source.append({"event": "completed"})
    backup_path = tmp_path / "backup" / "audit.sqlite"
    backup_result = source.backup_to(backup_path)
    assert backup_result["events"] == 2

    target = SQLiteRuntimeAuditStore(tmp_path / "target-audit.sqlite")
    target.append({"event": "old-target"})
    restored = target.restore_from(backup_path)
    assert restored["events"] == 2
    assert target.verify_chain()["valid"] is True
    with pytest.raises(RuntimeDenied, match="duplicate"):
        target.append({"event": "duplicate"}, idempotency_key="once")


def test_runtime_audit_backup_restore_reject_same_path(tmp_path):
    database = tmp_path / "audit.sqlite"
    store = SQLiteRuntimeAuditStore(database)
    with pytest.raises(ValueError, match="differ"):
        store.backup_to(database)
    with pytest.raises(ValueError, match="differ"):
        store.restore_from(database)


def test_runtime_audit_refuses_to_extend_corrupt_chain(tmp_path):
    database = tmp_path / "corrupt-audit.sqlite"
    store = SQLiteRuntimeAuditStore(database)
    store.append({"event": "first"})
    with sqlite3.connect(database) as db:
        db.execute("UPDATE kee_runtime_audit SET event_json='{}' WHERE event_id=1")
    with pytest.raises(RuntimeDenied, match="corrupt"):
        store.append({"event": "second"})
    with pytest.raises(RuntimeDenied, match="corrupt"):
        store.backup_to(tmp_path / "bad-backup.sqlite")


def test_runtime_audit_refuses_corrupt_restore_source(tmp_path):
    source_path = tmp_path / "corrupt-source.sqlite"
    source = SQLiteRuntimeAuditStore(source_path)
    source.append({"event": "one"})
    with sqlite3.connect(source_path) as db:
        db.execute("UPDATE kee_runtime_audit SET event_json='{}' WHERE event_id=1")
    target = SQLiteRuntimeAuditStore(tmp_path / "target.sqlite")
    target.append({"event": "keep"})
    with pytest.raises(RuntimeDenied, match="corrupt"):
        target.restore_from(source_path)
    assert target.verify_chain()["events_checked"] == 1


@pytest.mark.anyio
async def test_cancelled_handler_records_interrupted_audit_event(tmp_path):
    async def handler(task):
        await asyncio.sleep(10)
    task = make_task()
    runtime, _, audit, now = build_runtime(tmp_path, task, handler, timeout=30)
    running = asyncio.create_task(
        runtime.execute(task, actor="u", request_id="cancel-test", now=now)
    )
    await asyncio.sleep(0.01)
    running.cancel()
    with pytest.raises(asyncio.CancelledError):
        await running
    assert audit.verify_chain()["valid"] is True
    with sqlite3.connect(audit.database) as db:
        events = [json.loads(row[0])["event"] for row in db.execute(
            "SELECT event_json FROM kee_runtime_audit ORDER BY event_id"
        )]
    assert events == ["tool_started", "tool_cancelled"]


@pytest.mark.anyio
async def test_oversized_handler_output_is_failed_not_returned(tmp_path):
    async def handler(task):
        return {"data": "x" * (70 * 1024)}
    task = make_task()
    runtime, _, audit, now = build_runtime(tmp_path, task, handler)
    result = await runtime.execute(task, actor="u", request_id="large-output", now=now)
    assert result["status"] == "failed"
    assert result["error_type"] == "ValueError"
    assert audit.verify_chain()["valid"] is True


@pytest.mark.anyio
async def test_authorization_callback_exception_fails_closed_and_is_audited(tmp_path):
    calls = []
    async def handler(task):
        calls.append(task)
    task = make_task()
    runtime, policy, audit, now = build_runtime(tmp_path, task, handler)
    def broken_policy(**kwargs):
        raise RuntimeError("private host detail")
    policy.authorize = broken_policy
    with pytest.raises(RuntimeDenied, match="authorization check failed"):
        await runtime.execute(task, actor="u", request_id="policy-error", now=now)
    assert not calls
    assert audit.verify_chain()["valid"] is True


def test_runtime_audit_requires_file_backed_database():
    with pytest.raises(ValueError, match="persistent database path"):
        SQLiteRuntimeAuditStore(":memory:")


@pytest.mark.parametrize("invalid_key", [123, "", " " , "x" * 257])
def test_runtime_audit_rejects_invalid_idempotency_key(tmp_path, invalid_key):
    store = SQLiteRuntimeAuditStore(tmp_path / "invalid-idempotency.sqlite")
    with pytest.raises(ValueError, match="idempotency_key"):
        store.append({"event": "invalid"}, idempotency_key=invalid_key)
