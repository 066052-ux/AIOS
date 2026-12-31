"""Durable at-least-once external audit delivery outbox (H007)."""
from __future__ import annotations
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import json, re, sqlite3, threading, time, uuid
from pathlib import Path
from typing import Any, Callable, Mapping, Protocol

class AuditOutboxError(RuntimeError): pass
class AuditLeaseLost(AuditOutboxError): pass
class AuditEventConflict(AuditOutboxError): pass

_KEYS=frozenset({"component","outcome","reason_code","action"})
_OUTCOME_VALUES=frozenset({"succeeded","failed","denied","skipped","timeout","unknown"})
_CODE=re.compile(r"^[a-z][a-z0-9_.-]{0,63}$")

def _ts(v: datetime)->str:
    if not isinstance(v,datetime) or v.tzinfo is None or v.utcoffset() is None: raise ValueError("timestamp must be timezone-aware")
    return v.astimezone(timezone.utc).isoformat()

def _meta(v: Mapping[str,Any])->str:
    if not isinstance(v,Mapping): raise ValueError("metadata must be a mapping")
    out={}
    for k,x in v.items():
        if k not in _KEYS: raise ValueError("metadata contains a non-allowlisted field")
        if not isinstance(x,str) or not _CODE.fullmatch(x):
            raise ValueError("metadata values must be controlled lowercase codes")
        if k=="outcome" and x not in _OUTCOME_VALUES:
            raise ValueError("metadata outcome must use a supported fixed value")
        out[k]=x
    return json.dumps(out,sort_keys=True,separators=(",",":"))

@dataclass(frozen=True)
class AuditEnvelope:
    event_id:str
    event_type:str
    occurred_at:datetime
    metadata:Mapping[str,str]

@dataclass(frozen=True)
class AuditDelivery:
    envelope:AuditEnvelope
    attempt_count:int
    lease_owner:str
    lease_token:str
    lease_until:datetime

@dataclass(frozen=True)
class AuditOutboxStatus:
    pending:int
    delivering:int
    delivered:int
    dead_letter:int

@dataclass(frozen=True)
class AuditOutboxHealth:
    pending_total:int
    pending_due:int
    delivering:int
    expired_leases:int
    dead_letter:int
    oldest_pending_age_seconds:float
    oldest_delivery_lease_remaining_seconds:float|None

class SQLiteAuditOutbox:
    """SQLite outbox. Sink I/O is caller-owned; delivery is at-least-once."""
    SCHEMA_VERSION=2
    def __init__(self,database:str,*,timeout_seconds:float=10.0):
        if not isinstance(database,str) or not database.strip() or database==":memory:": raise ValueError("database must be a persistent file path")
        if isinstance(timeout_seconds,bool) or not isinstance(timeout_seconds,(int,float)) or timeout_seconds<=0: raise ValueError("timeout_seconds must be positive")
        self.database=database; self.timeout_seconds=float(timeout_seconds)
        Path(database).parent.mkdir(parents=True,exist_ok=True); self._init()
    @contextmanager
    def _db(self):
        c=sqlite3.connect(self.database,timeout=self.timeout_seconds,isolation_level=None)
        c.row_factory=sqlite3.Row; c.execute("PRAGMA busy_timeout=%d"%int(self.timeout_seconds*1000))
        c.execute("PRAGMA foreign_keys=ON"); c.execute("PRAGMA journal_mode=WAL"); c.execute("PRAGMA synchronous=FULL")
        try:
            yield c
        finally:
            c.close()
    def _init(self):
        with self._db() as c:
            if c.execute("PRAGMA user_version").fetchone()[0]>self.SCHEMA_VERSION: raise AuditOutboxError("database schema is newer than this runtime")
            c.executescript("""
            CREATE TABLE IF NOT EXISTS aios_audit_outbox(
              event_id TEXT PRIMARY KEY,event_type TEXT NOT NULL,occurred_at TEXT NOT NULL,
              metadata_json TEXT NOT NULL,status TEXT NOT NULL CHECK(status IN ('pending','delivering','delivered','dead')),
              attempt_count INTEGER NOT NULL DEFAULT 0 CHECK(attempt_count>=0),next_attempt_at TEXT NOT NULL,
              lease_owner TEXT,lease_token TEXT,lease_until TEXT,last_error_code TEXT,
              created_at TEXT NOT NULL,delivered_at TEXT);
            CREATE INDEX IF NOT EXISTS idx_aios_audit_claim ON aios_audit_outbox(status,next_attempt_at,lease_until,created_at);
            CREATE TABLE IF NOT EXISTS aios_audit_purge_tombstones(
              event_id TEXT PRIMARY KEY,purged_at TEXT NOT NULL,reason_code TEXT NOT NULL);
            """)
            c.execute(f"PRAGMA user_version={self.SCHEMA_VERSION}")
    @staticmethod
    def _id(v):
        if not isinstance(v,str) or not v.strip() or len(v)>200: raise ValueError("event_id must be bounded non-empty text")
        return v
    def enqueue(self,e:AuditEnvelope)->bool:
        if not isinstance(e,AuditEnvelope): raise ValueError("envelope must be AuditEnvelope")
        eid=self._id(e.event_id)
        if not isinstance(e.event_type,str) or not _CODE.fullmatch(e.event_type): raise ValueError("event_type must be a controlled lowercase code")
        occurred=_ts(e.occurred_at); meta=_meta(e.metadata); now=datetime.now(timezone.utc).isoformat()
        with self._db() as c:
            c.execute("BEGIN IMMEDIATE")
            tombstone=c.execute("SELECT 1 FROM aios_audit_purge_tombstones WHERE event_id=?",(eid,)).fetchone()
            if tombstone: raise AuditEventConflict("event_id has already been purged and cannot be reused")
            row=c.execute("SELECT event_type,occurred_at,metadata_json FROM aios_audit_outbox WHERE event_id=?",(eid,)).fetchone()
            if row:
                if (row["event_type"],row["occurred_at"],row["metadata_json"])!=(e.event_type,occurred,meta): raise AuditEventConflict("event_id reused with different content")
                c.commit(); return False
            c.execute("INSERT INTO aios_audit_outbox(event_id,event_type,occurred_at,metadata_json,status,next_attempt_at,created_at) VALUES(?,?,?,?,'pending',?,?)",(eid,e.event_type,occurred,meta,now,now))
            c.commit(); return True
    def claim_next(self,worker_id:str,*,now:datetime,lease_seconds:float=30.0)->AuditDelivery|None:
        if not isinstance(worker_id,str) or not worker_id.strip() or len(worker_id)>160: raise ValueError("worker_id must be bounded non-empty text")
        if isinstance(lease_seconds,bool) or not isinstance(lease_seconds,(int,float)) or lease_seconds<=0: raise ValueError("lease_seconds must be positive")
        n=_ts(now); until=now+timedelta(seconds=float(lease_seconds)); token=uuid.uuid4().hex
        with self._db() as c:
            c.execute("BEGIN IMMEDIATE")
            row=c.execute("""SELECT * FROM aios_audit_outbox WHERE
              (status='pending' AND next_attempt_at<=?) OR (status='delivering' AND lease_until<=?)
              ORDER BY created_at,event_id LIMIT 1""",(n,n)).fetchone()
            if row is None: c.commit(); return None
            changed=c.execute("""UPDATE aios_audit_outbox SET status='delivering',attempt_count=attempt_count+1,
              lease_owner=?,lease_token=?,lease_until=? WHERE event_id=? AND
              ((status='pending' AND next_attempt_at<=?) OR (status='delivering' AND lease_until<=?))""",
              (worker_id,token,_ts(until),row["event_id"],n,n)).rowcount
            if changed!=1: c.rollback(); return None
            c.commit()
        env=AuditEnvelope(row["event_id"],row["event_type"],datetime.fromisoformat(row["occurred_at"]),json.loads(row["metadata_json"]))
        return AuditDelivery(env,row["attempt_count"]+1,worker_id,token,until)
    def acknowledge(self,d:AuditDelivery,*,now:datetime)->None:
        at=_ts(now)
        with self._db() as c:
            c.execute("BEGIN IMMEDIATE")
            n=c.execute("""UPDATE aios_audit_outbox SET status='delivered',delivered_at=?,lease_owner=NULL,lease_token=NULL,lease_until=NULL
              WHERE event_id=? AND status='delivering' AND lease_owner=? AND lease_token=? AND lease_until>?""",
              (at,d.envelope.event_id,d.lease_owner,d.lease_token,at)).rowcount
            if n!=1: raise AuditLeaseLost("delivery lease is no longer owned by this worker")
            c.commit()
    def fail(self,d:AuditDelivery,*,error_code:str,retry_at:datetime,max_attempts:int=8,now:datetime|None=None)->str:
        if not isinstance(error_code,str) or not _CODE.fullmatch(error_code): raise ValueError("error_code must be a bounded non-sensitive code")
        if isinstance(max_attempts,bool) or not isinstance(max_attempts,int) or max_attempts<1: raise ValueError("max_attempts must be positive")
        status="dead" if d.attempt_count>=max_attempts else "pending"; retry=_ts(retry_at); claimed_at=_ts(now or datetime.now(timezone.utc))
        with self._db() as c:
            c.execute("BEGIN IMMEDIATE")
            n=c.execute("""UPDATE aios_audit_outbox SET status=?,next_attempt_at=?,last_error_code=?,lease_owner=NULL,lease_token=NULL,lease_until=NULL
              WHERE event_id=? AND status='delivering' AND lease_owner=? AND lease_token=? AND lease_until>?""",
              (status,retry,error_code,d.envelope.event_id,d.lease_owner,d.lease_token,claimed_at)).rowcount
            if n!=1: raise AuditLeaseLost("delivery lease is no longer owned by this worker")
            c.commit()
        return status
    def replay_dead_letter(self,event_id:str,*,at:datetime)->None:
        with self._db() as c:
            c.execute("BEGIN IMMEDIATE")
            n=c.execute("""UPDATE aios_audit_outbox SET status='pending',attempt_count=0,next_attempt_at=?,last_error_code=NULL,
              lease_owner=NULL,lease_token=NULL,lease_until=NULL WHERE event_id=? AND status='dead'""",(_ts(at),self._id(event_id))).rowcount
            if n!=1: raise AuditOutboxError("dead-letter event not found")
            c.commit()
    def status(self)->AuditOutboxStatus:
        with self._db() as c: rows=c.execute("SELECT status,COUNT(*) AS n FROM aios_audit_outbox GROUP BY status").fetchall()
        d={r["status"]:r["n"] for r in rows}
        return AuditOutboxStatus(d.get("pending",0),d.get("delivering",0),d.get("delivered",0),d.get("dead",0))

    def health(self,*,now:datetime)->AuditOutboxHealth:
        """Return aggregate queue health only; never exposes event IDs or payloads."""
        at=_ts(now)
        with self._db() as c:
            row=c.execute("""SELECT
              SUM(CASE WHEN status='pending' THEN 1 ELSE 0 END) AS pending_total,
              SUM(CASE WHEN status='pending' AND next_attempt_at<=? THEN 1 ELSE 0 END) AS pending_due,
              SUM(CASE WHEN status='delivering' THEN 1 ELSE 0 END) AS delivering,
              SUM(CASE WHEN status='delivering' AND lease_until<=? THEN 1 ELSE 0 END) AS expired_leases,
              SUM(CASE WHEN status='dead' THEN 1 ELSE 0 END) AS dead_letter,
              MIN(CASE WHEN status='pending' THEN created_at END) AS oldest_pending_at,
              MIN(CASE WHEN status='delivering' THEN lease_until END) AS earliest_lease_until
              FROM aios_audit_outbox""",(at,at)).fetchone()
        oldest_age=0.0
        if row["oldest_pending_at"] is not None:
            oldest_age=max(0.0,(now.astimezone(timezone.utc)-datetime.fromisoformat(row["oldest_pending_at"])).total_seconds())
        lease_remaining=None
        if row["earliest_lease_until"] is not None:
            lease_remaining=(datetime.fromisoformat(row["earliest_lease_until"])-now.astimezone(timezone.utc)).total_seconds()
        return AuditOutboxHealth(
            int(row["pending_total"] or 0),int(row["pending_due"] or 0),
            int(row["delivering"] or 0),int(row["expired_leases"] or 0),
            int(row["dead_letter"] or 0),
            oldest_age,lease_remaining,
        )


class AuditSink(Protocol):
    """External receiver; implementations must deduplicate by envelope.event_id."""
    def deliver(self, envelope: AuditEnvelope) -> None: ...


@dataclass(frozen=True)
class AuditDispatchResult:
    outcome: str
    event_id: str | None
    attempt_count: int | None


class AuditDispatcher:
    """One bounded delivery attempt; schedule this from an external worker loop.

    The receiver must be idempotent by stable event ID. A process crash after
    receiver acceptance and before local acknowledgement intentionally causes
    redelivery after lease expiry.
    """
    def __init__(
        self,
        outbox: SQLiteAuditOutbox,
        sink: AuditSink,
        *,
        worker_id: str,
        lease_seconds: float = 30.0,
        max_attempts: int = 8,
        base_retry_seconds: float = 1.0,
        max_retry_seconds: float = 300.0,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        if not callable(getattr(sink, "deliver", None)):
            raise ValueError("sink must implement deliver")
        if not isinstance(worker_id, str) or not worker_id.strip():
            raise ValueError("worker_id must be non-empty")
        for name, value in (("lease_seconds", lease_seconds), ("base_retry_seconds", base_retry_seconds), ("max_retry_seconds", max_retry_seconds)):
            if isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0:
                raise ValueError(f"{name} must be positive")
        if isinstance(max_attempts, bool) or not isinstance(max_attempts, int) or max_attempts < 1:
            raise ValueError("max_attempts must be positive")
        self.outbox, self.sink, self.worker_id = outbox, sink, worker_id
        self.lease_seconds, self.max_attempts = float(lease_seconds), max_attempts
        self.base_retry_seconds, self.max_retry_seconds = float(base_retry_seconds), float(max_retry_seconds)
        self.clock = clock or (lambda: datetime.now(timezone.utc))

    def dispatch_once(self) -> AuditDispatchResult:
        now = self.clock()
        delivery = self.outbox.claim_next(self.worker_id, now=now, lease_seconds=self.lease_seconds)
        if delivery is None:
            return AuditDispatchResult("idle", None, None)
        try:
            self.sink.deliver(delivery.envelope)
        except Exception as exc:
            delay = min(self.max_retry_seconds, self.base_retry_seconds * (2 ** min(delivery.attempt_count - 1, 30)))
            candidate_code = getattr(exc, "error_code", None)
            error_code = candidate_code if isinstance(candidate_code, str) and _CODE.fullmatch(candidate_code) else "sink_delivery_failed"
            try:
                status = self.outbox.fail(
                    delivery, error_code=error_code,
                    retry_at=self.clock() + timedelta(seconds=delay),
                    max_attempts=self.max_attempts, now=self.clock(),
                )
            except AuditLeaseLost:
                return AuditDispatchResult("lease_lost", delivery.envelope.event_id, delivery.attempt_count)
            return AuditDispatchResult(status, delivery.envelope.event_id, delivery.attempt_count)
        try:
            self.outbox.acknowledge(delivery, now=self.clock())
        except AuditLeaseLost:
            return AuditDispatchResult("lease_lost", delivery.envelope.event_id, delivery.attempt_count)
        return AuditDispatchResult("delivered", delivery.envelope.event_id, delivery.attempt_count)


@dataclass(frozen=True)
class AuditWorkerReport:
    dispatched: int
    delivered: int
    retried: int
    dead_lettered: int
    lease_lost: int
    stopped: bool


class AuditStopSignal(Protocol):
    def is_set(self) -> bool: ...
    def wait(self, timeout: float | None = None) -> bool: ...


class AuditWorker:
    """Cooperative bounded polling loop; caller owns thread/process supervision."""
    def __init__(self, dispatcher: AuditDispatcher, *, idle_wait_seconds: float = 0.5, max_events: int | None = None) -> None:
        if isinstance(idle_wait_seconds, bool) or not isinstance(idle_wait_seconds, (int, float)) or idle_wait_seconds <= 0:
            raise ValueError("idle_wait_seconds must be positive")
        if max_events is not None and (isinstance(max_events, bool) or not isinstance(max_events, int) or max_events < 1):
            raise ValueError("max_events must be positive when provided")
        self.dispatcher = dispatcher
        self.idle_wait_seconds = float(idle_wait_seconds)
        self.max_events = max_events

    def run(self, stop_signal: AuditStopSignal) -> AuditWorkerReport:
        if not callable(getattr(stop_signal, "is_set", None)) or not callable(getattr(stop_signal, "wait", None)):
            raise ValueError("stop_signal must provide is_set and wait")
        dispatched = delivered = retried = dead = lease_lost = 0
        while not stop_signal.is_set() and (self.max_events is None or dispatched < self.max_events):
            result = self.dispatcher.dispatch_once()
            if result.outcome == "idle":
                stop_signal.wait(self.idle_wait_seconds)
                continue
            dispatched += 1
            if result.outcome == "delivered":
                delivered += 1
            elif result.outcome == "pending":
                retried += 1
            elif result.outcome == "dead":
                dead += 1
            elif result.outcome == "lease_lost":
                lease_lost += 1
        return AuditWorkerReport(dispatched, delivered, retried, dead, lease_lost, stop_signal.is_set())


@dataclass(frozen=True)
class AuditSupervisorReport:
    worker_count: int
    alive_workers: int
    completed_workers: int
    failed_workers: int
    worker_reports: tuple[AuditWorkerReport, ...]
    restart_attempts: int = 0


class AuditWorkerSupervisor:
    """Bounded in-process thread supervisor with bounded per-slot restart; process supervision stays external."""
    def __init__(
        self,
        worker_factory: Callable[[str], AuditWorker],
        *,
        worker_count: int = 1,
        worker_id_prefix: str = "audit-worker",
        max_restarts: int = 2,
        restart_backoff_seconds: float = 0.1,
        max_restart_backoff_seconds: float = 2.0,
    ) -> None:
        if not callable(worker_factory):
            raise ValueError("worker_factory must be callable")
        if isinstance(worker_count, bool) or not isinstance(worker_count, int) or worker_count < 1 or worker_count > 32:
            raise ValueError("worker_count must be between 1 and 32")
        if not isinstance(worker_id_prefix, str) or not _CODE.fullmatch(worker_id_prefix):
            raise ValueError("worker_id_prefix must be a controlled lowercase code")
        if isinstance(max_restarts, bool) or not isinstance(max_restarts, int) or not 0 <= max_restarts <= 10:
            raise ValueError("max_restarts must be between 0 and 10")
        for name, value in (("restart_backoff_seconds", restart_backoff_seconds), ("max_restart_backoff_seconds", max_restart_backoff_seconds)):
            if isinstance(value, bool) or not isinstance(value, (int, float)) or value < 0:
                raise ValueError(f"{name} must be non-negative")
        if max_restart_backoff_seconds < restart_backoff_seconds:
            raise ValueError("max restart backoff must be >= initial restart backoff")
        self.worker_factory = worker_factory
        self.worker_count = worker_count
        self.worker_id_prefix = worker_id_prefix
        self.max_restarts = max_restarts
        self.restart_backoff_seconds = float(restart_backoff_seconds)
        self.max_restart_backoff_seconds = float(max_restart_backoff_seconds)
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []
        self._reports: list[AuditWorkerReport] = []
        self._failures = 0
        self._restart_attempts = 0
        self._started = False

    def start(self) -> None:
        with self._lock:
            if any(thread.is_alive() for thread in self._threads):
                raise AuditOutboxError("supervisor is already running")
            self._stop = threading.Event()
            self._threads = []
            self._reports = []
            self._failures = 0
            self._restart_attempts = 0
            self._started = True
            for index in range(self.worker_count):
                worker_id = f"{self.worker_id_prefix}-{index + 1}"
                thread = threading.Thread(
                    target=self._run_worker,
                    args=(worker_id,),
                    name=worker_id,
                    daemon=True,
                )
                self._threads.append(thread)
                thread.start()

    def _run_worker(self, worker_id: str) -> None:
        failures = 0
        while not self._stop.is_set():
            try:
                worker = self.worker_factory(worker_id)
                if not isinstance(worker, AuditWorker):
                    raise TypeError("worker_factory must return AuditWorker")
                report = worker.run(self._stop)
                with self._lock:
                    self._reports.append(report)
                return
            except Exception:
                with self._lock:
                    self._failures += 1
                if self._stop.is_set() or failures >= self.max_restarts:
                    return
                failures += 1
                with self._lock:
                    self._restart_attempts += 1
                delay = min(
                    self.restart_backoff_seconds * (2 ** (failures - 1)),
                    self.max_restart_backoff_seconds,
                )
                if self._stop.wait(delay):
                    return

    def stop(self, *, timeout_seconds: float = 10.0) -> AuditSupervisorReport:
        if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, (int, float)) or timeout_seconds < 0:
            raise ValueError("timeout_seconds must be non-negative")
        self._stop.set()
        deadline = time.monotonic() + float(timeout_seconds)
        for thread in self._threads:
            thread.join(max(0.0, deadline - time.monotonic()))
        return self.status()

    def status(self) -> AuditSupervisorReport:
        with self._lock:
            alive = sum(thread.is_alive() for thread in self._threads)
            return AuditSupervisorReport(
                self.worker_count if self._started else 0,
                alive,
                len(self._reports),
                self._failures,
                tuple(self._reports),
                self._restart_attempts,
            )
