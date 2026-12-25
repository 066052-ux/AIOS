"""Host-controlled, deny-by-default Agent Runtime (M044).

Only explicitly registered async handlers can run. Identity, approvals and
authorization are supplied by trusted host interfaces, never by MCP callers.
"""
from __future__ import annotations

import asyncio
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
import hashlib
import json
import re
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any, Protocol

from .task_executor import task_fingerprint

MAX_RUNTIME_REQUEST_BYTES = 64 * 1024
MAX_RUNTIME_OUTPUT_BYTES = 64 * 1024
_TOOL_NAME = re.compile(r"^[a-z][a-z0-9_.-]{1,63}$")


class Capability(str, Enum):
    READ = "read"
    WRITE = "write"
    NETWORK = "network"
    DESTRUCTIVE = "destructive"


class RuntimeDenied(PermissionError):
    """A request was rejected before a handler could run."""


@dataclass(frozen=True)
class ToolDefinition:
    name: str
    input_schema: dict[str, Any]
    capability: Capability
    handler: Any
    timeout_seconds: float = 15.0
    idempotency_required: bool = True


class ApprovalStore(Protocol):
    def get_approval(self, task_id: str) -> dict[str, Any] | None: ...


class AuthorizationPolicy(Protocol):
    version: str
    def authorize(self, *, actor: str, tool_name: str,
                  capability: Capability, task: dict[str, Any]) -> bool: ...


class TaskLifecycleApprovalStore:
    """Read approved evidence from the trusted append-only task lifecycle store."""

    def __init__(self, task_store: Any):
        if (not callable(getattr(task_store, "get_task", None))
                or not callable(getattr(task_store, "verify_event_chain", None))):
            raise TypeError("task_store must expose get_task and verify_event_chain")
        self.task_store = task_store

    def get_approval(self, task_id: str) -> dict[str, Any] | None:
        item = self.task_store.get_task(task_id)
        if item is None or item.get("state") not in {"approved", "running"}:
            return None
        chain = self.task_store.verify_event_chain(task_id)
        if not isinstance(chain, dict) or chain.get("status") != "chain_valid":
            return None
        for event in reversed(item.get("events", [])):
            if event.get("event_type") != "approved":
                continue
            payload = event.get("payload", {})
            if payload.get("approved") is not True:
                return None
            return {
                "task_id": task_id,
                "approved": True,
                "approver": payload.get("approver"),
                "approved_at": payload.get("approved_at", event.get("occurred_at")),
                "expires_at": payload.get("expires_at"),
                "policy_version": payload.get("policy_version"),
                "idempotency_key": payload.get("idempotency_key"),
                "task_sha256": payload.get("task_sha256"),
            }
        return None


class ToolRegistry:
    """Explicit allowlist; rejects duplicate names and non-async handlers."""

    def __init__(self) -> None:
        self._tools: dict[str, ToolDefinition] = {}

    def register(self, tool: ToolDefinition) -> None:
        if not isinstance(tool, ToolDefinition):
            raise TypeError("tool must be a ToolDefinition")
        if not _TOOL_NAME.fullmatch(tool.name):
            raise ValueError("invalid tool name")
        if tool.name in self._tools:
            raise ValueError("tool name already registered")
        if not isinstance(tool.capability, Capability):
            raise ValueError("tool capability must be declared")
        if not isinstance(tool.input_schema, dict) or tool.input_schema.get("type") != "object":
            raise ValueError("tool input_schema must declare an object")
        if not callable(tool.handler) or not asyncio.iscoroutinefunction(tool.handler):
            raise ValueError("tool handler must be async so timeout cancellation is enforceable")
        if (not isinstance(tool.timeout_seconds, (int, float))
                or isinstance(tool.timeout_seconds, bool)
                or not 0 < tool.timeout_seconds <= 300):
            raise ValueError("timeout_seconds must be greater than 0 and at most 300")
        self._tools[tool.name] = tool

    def get(self, name: str) -> ToolDefinition | None:
        return self._tools.get(name)

    def names(self) -> tuple[str, ...]:
        return tuple(sorted(self._tools))


class SQLiteRuntimeAuditStore:
    """Append-only hash-chained runtime audit and idempotency ledger."""

    def __init__(self, database: str | Path):
        if str(database) == ":memory:":
            raise ValueError("runtime audit storage requires a persistent database path")
        self.database = str(Path(database).expanduser())
        Path(self.database).resolve().parent.mkdir(parents=True, exist_ok=True)
        self._initialize()

    def _initialize(self) -> None:
        """Apply ordered migrations while preserving existing audit rows."""
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("""CREATE TABLE IF NOT EXISTS kee_runtime_audit_schema_migrations (
                version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)""")
            current = db.execute(
                "SELECT COALESCE(MAX(version), 0) FROM kee_runtime_audit_schema_migrations"
            ).fetchone()[0]
            if current > 2:
                raise RuntimeError(
                    f"Runtime audit schema {current} is newer than supported 2"
                )
            if current < 1:
                db.execute("""CREATE TABLE IF NOT EXISTS kee_runtime_audit (
                    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_json TEXT NOT NULL,
                    previous_sha256 TEXT NOT NULL,
                    event_sha256 TEXT NOT NULL UNIQUE,
                    idempotency_key TEXT UNIQUE
                )""")
                db.execute(
                    "INSERT INTO kee_runtime_audit_schema_migrations(version, applied_at) "
                    "VALUES (1, datetime('now'))"
                )
                current = 1
            if current < 2:
                columns = {
                    row["name"] for row in db.execute(
                        "PRAGMA table_info(kee_runtime_audit)"
                    ).fetchall()
                }
                if "hash_version" not in columns:
                    db.execute(
                        "ALTER TABLE kee_runtime_audit "
                        "ADD COLUMN hash_version INTEGER NOT NULL DEFAULT 1"
                    )
                db.execute(
                    "INSERT INTO kee_runtime_audit_schema_migrations(version, applied_at) "
                    "VALUES (2, datetime('now'))"
                )
            db.commit()

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.database, timeout=30, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA busy_timeout=30000")
        return db

    @staticmethod
    def _canonical(value: Any) -> str:
        return json.dumps(value, ensure_ascii=False, sort_keys=True,
                          separators=(",", ":"), allow_nan=False)

    @staticmethod
    def _verify_connection(db: sqlite3.Connection) -> dict[str, Any]:
        """Verify SQLite structure and the complete append-only hash chain."""
        integrity = db.execute("PRAGMA integrity_check").fetchone()
        if integrity is None or integrity[0] != "ok":
            return {"valid": False, "reason": "sqlite_integrity_failure"}
        columns = {
            row["name"] for row in db.execute(
                "PRAGMA table_info(kee_runtime_audit)"
            ).fetchall()
        }
        has_hash_version = "hash_version" in columns
        has_idempotency = "idempotency_key" in columns
        selected = ["event_json", "previous_sha256", "event_sha256"]
        selected.append("idempotency_key" if has_idempotency else "NULL AS idempotency_key")
        selected.append("hash_version" if has_hash_version else "1 AS hash_version")
        rows = db.execute(
            f"SELECT {', '.join(selected)} FROM kee_runtime_audit ORDER BY event_id"
        ).fetchall()
        previous_hash = "0" * 64
        for index, row in enumerate(rows, start=1):
            if row["previous_sha256"] != previous_hash:
                return {"valid": False, "events_checked": index - 1,
                        "failed_event": index, "reason": "previous_hash_mismatch"}
            version = row["hash_version"]
            if version == 1:
                # Backward-compatible verification for pre-M048 audit records.
                payload = previous_hash + row["event_json"]
            elif version == 2:
                payload = previous_hash + SQLiteRuntimeAuditStore._canonical({
                    "event_json": row["event_json"],
                    "idempotency_key": row["idempotency_key"],
                })
            else:
                return {"valid": False, "events_checked": index - 1,
                        "failed_event": index, "reason": "unsupported_hash_version"}
            digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
            if digest != row["event_sha256"]:
                return {"valid": False, "events_checked": index - 1,
                        "failed_event": index, "reason": "event_hash_mismatch"}
            previous_hash = digest
        return {"valid": True, "events_checked": len(rows), "head_sha256": previous_hash}

    def append(self, event: dict[str, Any], *, idempotency_key: str | None = None) -> dict[str, Any]:
        if idempotency_key is not None and (
            not isinstance(idempotency_key, str)
            or not idempotency_key.strip()
            or len(idempotency_key) > 256
        ):
            raise ValueError("idempotency_key must be a non-empty string of at most 256 characters")
        encoded = self._canonical(event)
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            integrity = self._verify_connection(db)
            if integrity.get("valid") is not True:
                db.rollback()
                raise RuntimeDenied("runtime audit chain is corrupt; append refused")
            previous_hash = integrity["head_sha256"]
            digest_payload = previous_hash + self._canonical({
                "event_json": encoded,
                "idempotency_key": idempotency_key,
            })
            digest = hashlib.sha256(digest_payload.encode("utf-8")).hexdigest()
            try:
                cur = db.execute(
                    "INSERT INTO kee_runtime_audit(event_json, previous_sha256, event_sha256, idempotency_key, hash_version) VALUES (?, ?, ?, ?, 2)",
                    (encoded, previous_hash, digest, idempotency_key),
                )
            except sqlite3.IntegrityError as exc:
                db.rollback()
                raise RuntimeDenied("duplicate idempotency key or audit event") from exc
            db.commit()
            return {"event_id": cur.lastrowid, "event_sha256": digest}

    def verify_chain(self) -> dict[str, Any]:
        with closing(self._connect()) as db:
            return self._verify_connection(db)

    def backup_to(self, destination: str | Path) -> dict[str, Any]:
        """Back up the audit database; an existing destination is overwritten."""
        target = Path(destination).expanduser()
        target.parent.mkdir(parents=True, exist_ok=True)
        if self.database != ":memory:" and Path(self.database).expanduser().resolve() == target.resolve():
            raise ValueError("backup destination must differ from source database")
        with closing(self._connect()) as source, closing(sqlite3.connect(str(target))) as backup:
            backup.row_factory = sqlite3.Row
            source_status = self._verify_connection(source)
            if source_status.get("valid") is not True:
                raise RuntimeDenied("source audit chain is corrupt; backup refused")
            source.backup(backup)
            backup_status = self._verify_connection(backup)
            if backup_status.get("valid") is not True:
                raise RuntimeError("backup audit verification failed")
        return {"status": "backup_created", "path": str(target),
                "events": source_status["events_checked"],
                "head_sha256": source_status["head_sha256"]}

    def restore_from(self, source: str | Path) -> dict[str, Any]:
        """Overwrite this audit database only from a structurally and cryptographically verified backup."""
        source_path = Path(source).expanduser()
        if not source_path.is_file():
            raise FileNotFoundError(source_path)
        if self.database != ":memory:" and source_path.resolve() == Path(self.database).expanduser().resolve():
            raise ValueError("restore source must differ from target database")
        with closing(sqlite3.connect(str(source_path))) as backup:
            backup.row_factory = sqlite3.Row
            source_status = self._verify_connection(backup)
            if source_status.get("valid") is not True:
                raise RuntimeDenied("restore source audit chain is corrupt; restore refused")
            with closing(self._connect()) as target:
                backup.backup(target)
                target_status = self._verify_connection(target)
        if target_status.get("valid") is not True:
            raise RuntimeError("restored audit database failed verification")
        # A legacy backup may predate the hash_version column; migrate it after
        # validating its original chain, then verify the migrated target again.
        self._initialize()
        target_status = self.verify_chain()
        if target_status.get("valid") is not True:
            raise RuntimeError("restored audit database failed post-migration verification")
        return {"status": "restore_completed",
                "events": target_status["events_checked"],
                "head_sha256": target_status["head_sha256"]}


def _validate_object(value: Any, schema: dict[str, Any]) -> None:
    if not isinstance(value, dict):
        raise ValueError("tool input must be an object")
    required = schema.get("required", [])
    properties = schema.get("properties", {})
    if not isinstance(required, list) or not isinstance(properties, dict):
        raise ValueError("invalid registered tool schema")
    if any(key not in value for key in required):
        raise ValueError("tool input is missing required fields")
    if schema.get("additionalProperties", False) is False:
        if set(value) - set(properties):
            raise ValueError("tool input contains unknown fields")
    for key, item in value.items():
        spec = properties.get(key)
        if spec is None:
            continue
        expected = spec.get("type")
        valid = {
            "string": lambda x: isinstance(x, str),
            "integer": lambda x: isinstance(x, int) and not isinstance(x, bool),
            "number": lambda x: isinstance(x, (int, float)) and not isinstance(x, bool),
            "boolean": lambda x: isinstance(x, bool),
            "object": lambda x: isinstance(x, dict),
            "array": lambda x: isinstance(x, list),
        }.get(expected)
        if valid is None or not valid(item):
            raise ValueError(f"tool input field {key!r} has invalid type")
        if expected == "string" and "maxLength" in spec and len(item) > spec["maxLength"]:
            raise ValueError(f"tool input field {key!r} exceeds maxLength")


def _parse_time(value: str) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise RuntimeDenied("approval expiry is missing")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise RuntimeDenied("approval expiry is invalid") from exc
    if parsed.tzinfo is None:
        raise RuntimeDenied("approval expiry must include a timezone")
    return parsed.astimezone(timezone.utc)


class AgentRuntime:
    """Execute only allowlisted async tools after host authorization and approval."""

    def __init__(self, *, registry: ToolRegistry, approval_store: ApprovalStore,
                 policy: AuthorizationPolicy, audit_store: SQLiteRuntimeAuditStore):
        self.registry = registry
        self.approval_store = approval_store
        self.policy = policy
        self.audit_store = audit_store

    async def execute(self, task: dict[str, Any], *, actor: str,
                      request_id: str, now: str) -> dict[str, Any]:
        """Execute or deny one request, recording denial metadata without payloads."""
        try:
            return await self._execute(task, actor=actor, request_id=request_id, now=now)
        except (RuntimeDenied, ValueError) as exc:
            task_id = task.get("task_id") if isinstance(task, dict) else None
            action = task.get("action") if isinstance(task, dict) else None
            self.audit_store.append({
                "event": "tool_denied",
                "request_id": request_id if isinstance(request_id, str) else "invalid",
                "task_id": task_id if isinstance(task_id, str) else None,
                "tool_name": action if isinstance(action, str) else None,
                "actor": actor if isinstance(actor, str) else "unknown",
                "reason": str(exc)[:240],
                "occurred_at": now if isinstance(now, str) else "unknown",
            })
            if isinstance(exc, RuntimeDenied):
                raise
            raise RuntimeDenied(str(exc)) from exc

    async def _execute(self, task: dict[str, Any], *, actor: str,
                       request_id: str, now: str) -> dict[str, Any]:
        if not isinstance(task, dict):
            raise RuntimeDenied("task must be an object")
        if not isinstance(actor, str) or not actor.strip():
            raise RuntimeDenied("authenticated host actor is required")
        if not isinstance(request_id, str) or not request_id.strip():
            raise RuntimeDenied("request_id is required")
        try:
            size = len(json.dumps(task, ensure_ascii=False, allow_nan=False).encode("utf-8"))
        except (TypeError, ValueError) as exc:
            raise RuntimeDenied("task must be JSON-compatible") from exc
        if size > MAX_RUNTIME_REQUEST_BYTES:
            raise RuntimeDenied("task exceeds runtime request size limit")
        if task.get("status") != "proposed" or task.get("execution") != "not_executed":
            raise RuntimeDenied("task is not in proposed/not_executed state")
        task_id = task.get("task_id")
        if not isinstance(task_id, str) or not task_id.strip():
            raise RuntimeDenied("task_id must be a non-empty string")

        action = task.get("action")
        tool = self.registry.get(action) if isinstance(action, str) else None
        if tool is None:
            raise RuntimeDenied("tool is not registered")
        tool_input = task.get("input", {})
        _validate_object(tool_input, tool.input_schema)

        approval = self.approval_store.get_approval(task.get("task_id", ""))
        if not isinstance(approval, dict) or approval.get("approved") is not True:
            raise RuntimeDenied("explicit approval is missing")
        fingerprint = task_fingerprint(task)
        if approval.get("task_id") != task.get("task_id") or approval.get("task_sha256") != fingerprint:
            raise RuntimeDenied("approval fingerprint does not match task")
        if approval.get("policy_version") != self.policy.version:
            raise RuntimeDenied("approval policy version is stale")
        if not isinstance(approval.get("approver"), str) or not approval["approver"].strip():
            raise RuntimeDenied("approval actor is missing")
        now_dt = _parse_time(now)
        if _parse_time(approval.get("expires_at", "")) <= now_dt:
            raise RuntimeDenied("approval has expired")

        # Check policy immediately before dispatch; host policy must derive actor
        # identity from its authenticated session, not from caller-provided text.
        try:
            allowed = self.policy.authorize(
                actor=actor, tool_name=tool.name, capability=tool.capability, task=task
            )
        except Exception as exc:
            raise RuntimeDenied("host authorization check failed") from exc
        if allowed is not True:
            raise RuntimeDenied("host authorization denied")

        idem = approval.get("idempotency_key")
        if tool.idempotency_required and (not isinstance(idem, str) or not idem.strip()):
            raise RuntimeDenied("approval idempotency key is required")

        started = {
            "event": "tool_started", "request_id": request_id, "task_id": task["task_id"],
            "task_sha256": fingerprint, "tool_name": tool.name,
            "capability": tool.capability.value, "actor": actor,
            "approver": approval["approver"], "policy_version": self.policy.version,
            "occurred_at": now_dt.isoformat(),
        }
        self.audit_store.append(started, idempotency_key=idem if tool.idempotency_required else None)
        # Revalidate immediately before handler invocation to narrow TOCTOU window.
        try:
            reauthorized = self.policy.authorize(
                actor=actor, tool_name=tool.name, capability=tool.capability, task=task
            )
        except Exception:
            reauthorized = False
        if reauthorized is not True:
            result = {"status": "blocked", "reason": "host authorization revoked"}
            self.audit_store.append({**started, "event": "tool_blocked", "reason": result["reason"]})
            return result
        try:
            output = await asyncio.wait_for(
                tool.handler(dict(task)), timeout=tool.timeout_seconds
            )
            encoded = json.dumps(output, ensure_ascii=False, sort_keys=True,
                                 separators=(",", ":"), allow_nan=False)
            if len(encoded.encode("utf-8")) > MAX_RUNTIME_OUTPUT_BYTES:
                raise ValueError("handler output exceeds runtime output size limit")
            safe_output = json.loads(encoded)
            result = {"status": "executed", "task_id": task["task_id"],
                      "tool_name": tool.name, "task_sha256": fingerprint,
                      "output": safe_output}
            final_event = {"event": "tool_completed", "request_id": request_id,
                           "task_id": task["task_id"], "tool_name": tool.name,
                           "task_sha256": fingerprint, "actor": actor,
                           "occurred_at": now_dt.isoformat()}
        except asyncio.CancelledError:
            self.audit_store.append({
                "event": "tool_cancelled", "request_id": request_id,
                "task_id": task["task_id"], "tool_name": tool.name,
                "task_sha256": fingerprint, "actor": actor,
                "occurred_at": now_dt.isoformat(),
            })
            raise
        except asyncio.TimeoutError:
            result = {"status": "timed_out", "task_id": task["task_id"],
                      "tool_name": tool.name, "task_sha256": fingerprint}
            final_event = {"event": "tool_timed_out", "request_id": request_id,
                           "task_id": task["task_id"], "tool_name": tool.name,
                           "task_sha256": fingerprint, "actor": actor,
                           "occurred_at": now_dt.isoformat()}
        except Exception as exc:
            # Avoid returning handler exception messages, which may contain secrets.
            result = {"status": "failed", "task_id": task["task_id"],
                      "tool_name": tool.name, "error_type": type(exc).__name__}
            final_event = {"event": "tool_failed", "request_id": request_id,
                           "task_id": task["task_id"], "tool_name": tool.name,
                           "task_sha256": fingerprint, "actor": actor,
                           "error_type": type(exc).__name__,
                           "occurred_at": now_dt.isoformat()}
        self.audit_store.append(final_event)
        return result


__all__ = [
    "AgentRuntime", "ApprovalStore", "AuthorizationPolicy", "Capability",
    "TaskLifecycleApprovalStore",
    "MAX_RUNTIME_REQUEST_BYTES", "MAX_RUNTIME_OUTPUT_BYTES", "RuntimeDenied", "SQLiteRuntimeAuditStore",
    "ToolDefinition", "ToolRegistry",
]
