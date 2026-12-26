"""Atomic multi-domain verifier high-water state repository.

This is a local SQLite reference adapter. Domain-specific cryptographic
verification remains the responsibility of trusted verifier callbacks.
"""
from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from contextlib import closing
from dataclasses import dataclass, field
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from types import MappingProxyType

from kee.anchor_protocol import AnchorProtocolError, canonical_json, strict_json_loads

STATE_DOMAINS = frozenset({
    "root_of_roots", "ita_authorization", "approver_root",
    "trust_policy", "arca_epoch", "transparency_tree_head",
})
_OBJECT_DOMAIN = b"KEE:M052:F7E:C:VERIFIER_STATE_OBJECT:V1\0"
_EVIDENCE_DOMAIN = b"KEE:M052:F7E:C:VERIFIER_STATE_EVIDENCE:V1\0"
_SNAPSHOT_DOMAIN = b"KEE:M052:F7E:C:VERIFIER_STATE_SNAPSHOT:V1\0"
_SNAPSHOT_FORMAT = "kee.m052.f7e.c.verifier-state-snapshot.v1"


class UnifiedVerifierStateError(ValueError):
    """Invalid verifier state or evidence."""


class UnifiedVerifierStateConflict(UnifiedVerifierStateError):
    """Rollback, gap, fork, equivocation or stale predecessor."""


@dataclass(frozen=True, slots=True)
class VerifierStateHead:
    domain: str
    subject_id: str
    sequence: int
    object_sha256: str
    predecessor_sha256: str | None
    scope: str
    accepted_at: str
    verification_profile: str


@dataclass(frozen=True, slots=True)
class VerifierStateCandidate:
    domain: str
    subject_id: str
    sequence: int
    predecessor_sha256: str | None
    scope: str
    canonical_object: bytes
    canonical_evidence: bytes
    verification_profile: str

    @property
    def object_sha256(self) -> str:
        return sha256(_OBJECT_DOMAIN + self.canonical_object).hexdigest()

    @property
    def evidence_sha256(self) -> str:
        return sha256(_EVIDENCE_DOMAIN + self.canonical_evidence).hexdigest()


@dataclass(frozen=True, slots=True)
class VerifierStateRecord:
    """Exact accepted canonical object/evidence visible in a transaction snapshot."""
    candidate: VerifierStateCandidate
    accepted_at: str


@dataclass(frozen=True, slots=True)
class VerifierValidationContext:
    """Immutable view of accepted state visible inside the active transaction."""
    heads: Mapping[tuple[str, str], VerifierStateHead]
    batch: tuple[VerifierStateCandidate, ...]
    records: Mapping[tuple[str, str], VerifierStateRecord] = field(
        default_factory=lambda: MappingProxyType({})
    )


VerifierCallback = Callable[[VerifierStateCandidate, VerifierValidationContext], None]


def _utc(value: object, field: str) -> str:
    from datetime import datetime
    if not isinstance(value, str) or not value.endswith("Z"):
        raise UnifiedVerifierStateError(f"{field} must be an ISO-8601 UTC timestamp")
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as exc:
        raise UnifiedVerifierStateError(f"{field} must be a valid UTC timestamp") from exc
    if parsed.utcoffset() is None or parsed.utcoffset().total_seconds() != 0:
        raise UnifiedVerifierStateError(f"{field} must be UTC")
    return value


def _canonical_json_bytes(raw: object, field: str) -> bytes:
    if not isinstance(raw, bytes) or not raw:
        raise UnifiedVerifierStateError(f"{field} must be non-empty canonical JSON bytes")
    try:
        parsed = strict_json_loads(raw)
        if canonical_json(parsed) != raw:
            raise ValueError("non-canonical JSON")
    except (AnchorProtocolError, TypeError, ValueError, json.JSONDecodeError) as exc:
        raise UnifiedVerifierStateError(f"{field} is not strict canonical JSON") from exc
    return raw


def _candidate_validate(candidate: VerifierStateCandidate) -> None:
    if not isinstance(candidate, VerifierStateCandidate):
        raise UnifiedVerifierStateError("batch entries must be VerifierStateCandidate")
    if candidate.domain not in STATE_DOMAINS:
        raise UnifiedVerifierStateError("unknown verifier state domain")
    for value, field in (
        (candidate.subject_id, "subject_id"),
        (candidate.scope, "scope"),
        (candidate.verification_profile, "verification_profile"),
    ):
        if (not isinstance(value, str) or not value.strip() or len(value) > 512
                or any(ord(ch) < 32 or ord(ch) == 127 for ch in value)):
            raise UnifiedVerifierStateError(f"{field} must be a valid non-empty string")
    if (isinstance(candidate.sequence, bool) or not isinstance(candidate.sequence, int)
            or candidate.sequence < 1):
        raise UnifiedVerifierStateError("sequence must be an integer >= 1")
    previous = candidate.predecessor_sha256
    if previous is not None and (
        not isinstance(previous, str) or len(previous) != 64
        or any(ch not in "0123456789abcdef" for ch in previous)
    ):
        raise UnifiedVerifierStateError("predecessor_sha256 must be lowercase SHA-256 hex or null")
    _canonical_json_bytes(candidate.canonical_object, "canonical_object")
    _canonical_json_bytes(candidate.canonical_evidence, "canonical_evidence")


class UnifiedVerifierStateStore:
    """One SQLite transaction for all accepted domain heads in a batch.

    Validators are trusted in-process verifier callbacks. They must verify
    signatures, authority, cross-domain bindings, time and scope. This store
    enforces canonical storage, sequencing, predecessor binding and atomicity;
    it does not replace those cryptographic verifiers.
    """

    def __init__(self, path: str | Path):
        self.path = str(path)
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("""CREATE TABLE IF NOT EXISTS verifier_state_heads (
                domain TEXT NOT NULL, subject_id TEXT NOT NULL,
                sequence INTEGER NOT NULL CHECK(sequence >= 1),
                object_sha256 TEXT NOT NULL, predecessor_sha256 TEXT,
                scope TEXT NOT NULL, accepted_at TEXT NOT NULL,
                verification_profile TEXT NOT NULL,
                PRIMARY KEY(domain, subject_id),
                UNIQUE(domain, subject_id, sequence)
            )""")
            db.execute("""CREATE TABLE IF NOT EXISTS verifier_state_history (
                domain TEXT NOT NULL, subject_id TEXT NOT NULL,
                sequence INTEGER NOT NULL CHECK(sequence >= 1),
                object_sha256 TEXT NOT NULL, evidence_sha256 TEXT NOT NULL,
                predecessor_sha256 TEXT, scope TEXT NOT NULL,
                canonical_object BLOB NOT NULL, canonical_evidence BLOB NOT NULL,
                verification_profile TEXT NOT NULL, accepted_at TEXT NOT NULL,
                previous_head_json BLOB,
                PRIMARY KEY(domain, subject_id, sequence),
                UNIQUE(domain, subject_id, object_sha256)
            )""")
            db.commit()

    @staticmethod
    def _head_from_row(row: tuple[object, ...]) -> VerifierStateHead:
        return VerifierStateHead(*row)

    @staticmethod
    def _record_from_history_row(row: tuple[object, ...]) -> VerifierStateRecord:
        (domain, subject_id, sequence, object_hash, evidence_hash, predecessor_hash,
         scope, object_raw, evidence_raw, profile, accepted_at) = row
        candidate = VerifierStateCandidate(
            domain=domain, subject_id=subject_id, sequence=sequence,
            predecessor_sha256=predecessor_hash, scope=scope,
            canonical_object=bytes(object_raw), canonical_evidence=bytes(evidence_raw),
            verification_profile=profile,
        )
        if candidate.object_sha256 != object_hash or candidate.evidence_sha256 != evidence_hash:
            raise UnifiedVerifierStateError("persisted state record digest mismatch")
        return VerifierStateRecord(candidate=candidate, accepted_at=accepted_at)

    @classmethod
    def _load_current_records(cls, db: sqlite3.Connection) -> dict[tuple[str, str], VerifierStateRecord]:
        rows = db.execute(
            "SELECT domain, subject_id, sequence, object_sha256, evidence_sha256, "
            "predecessor_sha256, scope, canonical_object, canonical_evidence, "
            "verification_profile, accepted_at FROM verifier_state_history "
            "ORDER BY domain, subject_id, sequence"
        ).fetchall()
        records: dict[tuple[str, str], VerifierStateRecord] = {}
        for row in rows:
            records[(row[0], row[1])] = cls._record_from_history_row(row)
        return records

    @classmethod
    def _load_record_at(cls, db: sqlite3.Connection, key: tuple[str, str], sequence: int) -> VerifierStateRecord | None:
        row = db.execute(
            "SELECT domain, subject_id, sequence, object_sha256, evidence_sha256, "
            "predecessor_sha256, scope, canonical_object, canonical_evidence, "
            "verification_profile, accepted_at FROM verifier_state_history "
            "WHERE domain=? AND subject_id=? AND sequence=?",
            (key[0], key[1], sequence),
        ).fetchone()
        return cls._record_from_history_row(row) if row is not None else None

    @staticmethod
    def _validate_persisted_state(db: sqlite3.Connection) -> None:
        """Fail closed if persisted history, digests, links or heads disagree."""
        history_rows = db.execute(
            "SELECT domain, subject_id, sequence, object_sha256, evidence_sha256, "
            "predecessor_sha256, scope, canonical_object, canonical_evidence, "
            "verification_profile, accepted_at, previous_head_json "
            "FROM verifier_state_history ORDER BY domain, subject_id, sequence"
        ).fetchall()
        grouped: dict[tuple[str, str], list[tuple[object, ...]]] = {}
        for row in history_rows:
            key = (row[0], row[1])
            grouped.setdefault(key, []).append(row)

        latest: dict[tuple[str, str], VerifierStateHead] = {}
        for (domain, subject_id), rows in grouped.items():
            previous: VerifierStateHead | None = None
            for expected_sequence, row in enumerate(rows, start=1):
                (row_domain, row_subject, sequence, object_hash, evidence_hash,
                 predecessor_hash, scope, object_raw, evidence_raw, profile,
                 accepted_at, previous_head_json) = row
                if row_domain not in STATE_DOMAINS or not isinstance(row_subject, str) or not row_subject:
                    raise UnifiedVerifierStateError("persisted history contains an invalid identity")
                if sequence != expected_sequence:
                    raise UnifiedVerifierStateError("persisted history sequence is discontinuous")
                if predecessor_hash != (previous.object_sha256 if previous else None):
                    raise UnifiedVerifierStateError("persisted history predecessor chain is inconsistent")
                _canonical_json_bytes(object_raw, "persisted canonical_object")
                _canonical_json_bytes(evidence_raw, "persisted canonical_evidence")
                calculated_object = sha256(_OBJECT_DOMAIN + object_raw).hexdigest()
                calculated_evidence = sha256(_EVIDENCE_DOMAIN + evidence_raw).hexdigest()
                if object_hash != calculated_object or evidence_hash != calculated_evidence:
                    raise UnifiedVerifierStateError("persisted history digest mismatch")
                _utc(accepted_at, "persisted accepted_at")
                expected_previous = None
                if previous is not None:
                    expected_previous = canonical_json({
                        "domain": previous.domain, "subject_id": previous.subject_id,
                        "sequence": previous.sequence, "object_sha256": previous.object_sha256,
                        "predecessor_sha256": previous.predecessor_sha256,
                        "scope": previous.scope, "accepted_at": previous.accepted_at,
                        "verification_profile": previous.verification_profile,
                    })
                if previous_head_json != expected_previous:
                    raise UnifiedVerifierStateError("persisted historical predecessor snapshot mismatch")
                previous = VerifierStateHead(
                    row_domain, row_subject, sequence, object_hash, predecessor_hash,
                    scope, accepted_at, profile
                )
            if previous is not None:
                latest[(domain, subject_id)] = previous

        head_rows = db.execute(
            "SELECT domain, subject_id, sequence, object_sha256, predecessor_sha256, "
            "scope, accepted_at, verification_profile FROM verifier_state_heads"
        ).fetchall()
        stored_heads = {(row[0], row[1]): VerifierStateHead(*row) for row in head_rows}
        if stored_heads.keys() != latest.keys():
            raise UnifiedVerifierStateError("persisted heads and history identities disagree")
        for key, head in stored_heads.items():
            if head != latest[key]:
                raise UnifiedVerifierStateError("persisted head does not match latest history")

    def get(self, domain: str, subject_id: str) -> VerifierStateHead | None:
        if domain not in STATE_DOMAINS or not isinstance(subject_id, str) or not subject_id:
            raise UnifiedVerifierStateError("invalid state lookup key")
        with closing(sqlite3.connect(self.path)) as db:
            row = db.execute(
                "SELECT domain, subject_id, sequence, object_sha256, predecessor_sha256, "
                "scope, accepted_at, verification_profile FROM verifier_state_heads "
                "WHERE domain=? AND subject_id=?", (domain, subject_id)
            ).fetchone()
        return self._head_from_row(row) if row else None

    def list_heads(self) -> tuple[VerifierStateHead, ...]:
        with closing(sqlite3.connect(self.path)) as db:
            rows = db.execute(
                "SELECT domain, subject_id, sequence, object_sha256, predecessor_sha256, "
                "scope, accepted_at, verification_profile FROM verifier_state_heads "
                "ORDER BY domain, subject_id"
            ).fetchall()
        return tuple(self._head_from_row(row) for row in rows)

    def history(self, domain: str, subject_id: str) -> tuple[Mapping[str, object], ...]:
        with closing(sqlite3.connect(self.path)) as db:
            rows = db.execute(
                "SELECT sequence, object_sha256, evidence_sha256, predecessor_sha256, "
                "scope, accepted_at, verification_profile FROM verifier_state_history "
                "WHERE domain=? AND subject_id=? ORDER BY sequence",
                (domain, subject_id),
            ).fetchall()
        fields = ("sequence", "object_sha256", "evidence_sha256", "predecessor_sha256",
                  "scope", "accepted_at", "verification_profile")
        return tuple(MappingProxyType(dict(zip(fields, row))) for row in rows)

    def accept_batch(
        self,
        candidates: Sequence[VerifierStateCandidate],
        *,
        validators: Mapping[str, VerifierCallback],
        verification_time: str,
    ) -> tuple[VerifierStateHead, ...]:
        """Validate and atomically advance one or more domain heads.

        Every candidate is checked against the current head read after BEGIN
        IMMEDIATE. A callback may inspect all current heads and the full batch
        to enforce cross-domain dependencies. Any exception rolls back all
        candidate history and head updates.
        """
        accepted_at = _utc(verification_time, "verification_time")
        if not isinstance(candidates, Sequence) or isinstance(candidates, (str, bytes)) or not candidates:
            raise UnifiedVerifierStateError("candidates must be a non-empty sequence")
        batch = tuple(candidates)
        for item in batch:
            _candidate_validate(item)
        keys = [(item.domain, item.subject_id) for item in batch]
        if len(set(keys)) != len(keys):
            raise UnifiedVerifierStateError("batch contains duplicate domain/subject entries")
        if not isinstance(validators, Mapping):
            raise UnifiedVerifierStateError("validators must be a mapping")
        for item in batch:
            if not callable(validators.get(item.domain)):
                raise UnifiedVerifierStateError(f"missing verifier callback for {item.domain}")

        with closing(sqlite3.connect(self.path, timeout=15)) as db:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN IMMEDIATE")
            try:
                self._validate_persisted_state(db)
                rows = db.execute(
                    "SELECT domain, subject_id, sequence, object_sha256, predecessor_sha256, "
                    "scope, accepted_at, verification_profile FROM verifier_state_heads"
                ).fetchall()
                heads = {(row[0], row[1]): self._head_from_row(row) for row in rows}
                current_records = self._load_current_records(db)
                operations: list[tuple[VerifierStateCandidate, VerifierStateHead | None, bytes | None]] = []
                retry_items: list[tuple[VerifierStateCandidate, VerifierStateHead, bytes | None]] = []
                new_items: list[tuple[VerifierStateCandidate, VerifierStateHead | None, bytes | None]] = []

                # Classify the entire batch before invoking any verifier callback.
                # This prevents mixed retry/new batches from receiving incoherent contexts.
                for item in batch:
                    key = (item.domain, item.subject_id)
                    current = heads.get(key)
                    previous_json: bytes | None = None
                    if current is None:
                        if item.sequence != 1 or item.predecessor_sha256 is not None:
                            raise UnifiedVerifierStateConflict("genesis must be sequence 1 with no predecessor")
                        new_items.append((item, None, None))
                        continue

                    if item.sequence == current.sequence:
                        hist = db.execute(
                            "SELECT object_sha256, evidence_sha256, predecessor_sha256, scope, "
                            "canonical_object, canonical_evidence, verification_profile, previous_head_json "
                            "FROM verifier_state_history WHERE domain=? AND subject_id=? AND sequence=?",
                            (item.domain, item.subject_id, item.sequence),
                        ).fetchone()
                        if hist is None:
                            raise UnifiedVerifierStateError("current head has no matching history")
                        (obj_hash, evidence_hash, prev_hash, scope, obj_raw, evidence_raw,
                         profile, previous_json) = hist
                        if (obj_hash != item.object_sha256 or evidence_hash != item.evidence_sha256
                                or prev_hash != item.predecessor_sha256 or scope != item.scope
                                or obj_raw != item.canonical_object or evidence_raw != item.canonical_evidence
                                or profile != item.verification_profile
                                or current.object_sha256 != obj_hash):
                            raise UnifiedVerifierStateConflict("same-sequence equivocation detected")
                        retry_items.append((item, current, previous_json))
                        continue

                    if item.sequence < current.sequence:
                        raise UnifiedVerifierStateConflict("state rollback detected")
                    if item.sequence != current.sequence + 1:
                        raise UnifiedVerifierStateConflict("state sequence gap detected")
                    if item.predecessor_sha256 != current.object_sha256:
                        raise UnifiedVerifierStateConflict("predecessor digest mismatch")
                    previous_json = canonical_json({
                        "domain": current.domain, "subject_id": current.subject_id,
                        "sequence": current.sequence, "object_sha256": current.object_sha256,
                        "predecessor_sha256": current.predecessor_sha256,
                        "scope": current.scope, "accepted_at": current.accepted_at,
                        "verification_profile": current.verification_profile,
                    })
                    new_items.append((item, current, previous_json))

                if retry_items and new_items:
                    raise UnifiedVerifierStateConflict("mixed retry and new candidates are not allowed")

                if retry_items:
                    retry_heads = dict(heads)
                    for item, _current, previous_json in retry_items:
                        key = (item.domain, item.subject_id)
                        if previous_json is None:
                            retry_heads.pop(key, None)
                        else:
                            try:
                                previous_record = strict_json_loads(previous_json)
                                if canonical_json(previous_record) != previous_json:
                                    raise ValueError("non-canonical predecessor snapshot")
                                retry_heads[key] = VerifierStateHead(**previous_record)
                            except (AnchorProtocolError, TypeError, ValueError) as exc:
                                raise UnifiedVerifierStateError(
                                    "persisted retry predecessor snapshot is invalid"
                                ) from exc
                    retry_records = dict(current_records)
                    for item, _current, _previous_json in retry_items:
                        key = (item.domain, item.subject_id)
                        if item.sequence == 1:
                            retry_records.pop(key, None)
                        else:
                            previous_record = self._load_record_at(db, key, item.sequence - 1)
                            if previous_record is None:
                                raise UnifiedVerifierStateError(
                                    "retry predecessor record is missing from persisted history"
                                )
                            retry_records[key] = previous_record
                    retry_context = VerifierValidationContext(
                        heads=MappingProxyType(retry_heads), batch=batch,
                        records=MappingProxyType(retry_records),
                    )
                    for item, _current, _previous_json in retry_items:
                        validators[item.domain](item, retry_context)
                    db.commit()
                    return tuple(heads[(item.domain, item.subject_id)] for item in batch)

                context = VerifierValidationContext(
                    heads=MappingProxyType(dict(heads)), batch=batch,
                    records=MappingProxyType(dict(current_records)),
                )
                for item, current, previous_json in new_items:
                    validators[item.domain](item, context)
                    operations.append((item, current, previous_json))

                results: list[VerifierStateHead] = []
                for item, current, previous_json in operations:
                    if current is not None and item.sequence == current.sequence:
                        results.append(current)
                        continue
                    db.execute(
                        "INSERT INTO verifier_state_history "
                        "(domain, subject_id, sequence, object_sha256, evidence_sha256, "
                        "predecessor_sha256, scope, canonical_object, canonical_evidence, "
                        "verification_profile, accepted_at, previous_head_json) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (item.domain, item.subject_id, item.sequence, item.object_sha256,
                         item.evidence_sha256, item.predecessor_sha256, item.scope,
                         item.canonical_object, item.canonical_evidence,
                         item.verification_profile, accepted_at, previous_json),
                    )
                    db.execute(
                        "INSERT INTO verifier_state_heads "
                        "(domain, subject_id, sequence, object_sha256, predecessor_sha256, "
                        "scope, accepted_at, verification_profile) VALUES (?, ?, ?, ?, ?, ?, ?, ?) "
                        "ON CONFLICT(domain, subject_id) DO UPDATE SET "
                        "sequence=excluded.sequence, object_sha256=excluded.object_sha256, "
                        "predecessor_sha256=excluded.predecessor_sha256, scope=excluded.scope, "
                        "accepted_at=excluded.accepted_at, verification_profile=excluded.verification_profile",
                        (item.domain, item.subject_id, item.sequence, item.object_sha256,
                         item.predecessor_sha256, item.scope, accepted_at, item.verification_profile),
                    )
                    results.append(VerifierStateHead(
                        item.domain, item.subject_id, item.sequence, item.object_sha256,
                        item.predecessor_sha256, item.scope, accepted_at, item.verification_profile
                    ))
                db.commit()
                return tuple(results)
            except Exception:
                db.rollback()
                raise



    def export_snapshot(self, *, created_at: str) -> bytes:
        """Export canonical evidence; this package is not a trust anchor."""
        timestamp = _utc(created_at, "created_at")
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("BEGIN")
            self._validate_persisted_state(db)
            rows = db.execute(
                "SELECT domain, subject_id, sequence, object_sha256, evidence_sha256, "
                "predecessor_sha256, scope, canonical_object, canonical_evidence, "
                "verification_profile, accepted_at FROM verifier_state_history "
                "ORDER BY domain, subject_id, sequence"
            ).fetchall()
            head_rows = db.execute(
                "SELECT domain, subject_id, sequence, object_sha256, predecessor_sha256, "
                "scope, accepted_at, verification_profile FROM verifier_state_heads "
                "ORDER BY domain, subject_id"
            ).fetchall()
            db.commit()
        records = []
        for row in rows:
            (domain, subject_id, sequence, object_hash, evidence_hash, predecessor,
             scope, object_raw, evidence_raw, profile, accepted_at) = row
            records.append({
                "domain": domain, "subject_id": subject_id, "sequence": sequence,
                "object_sha256": object_hash, "evidence_sha256": evidence_hash,
                "predecessor_sha256": predecessor, "scope": scope,
                "canonical_object": strict_json_loads(bytes(object_raw)),
                "canonical_evidence": strict_json_loads(bytes(evidence_raw)),
                "verification_profile": profile, "accepted_at": accepted_at,
            })
        heads = [{
            "domain": row[0], "subject_id": row[1], "sequence": row[2],
            "object_sha256": row[3], "predecessor_sha256": row[4],
            "scope": row[5], "accepted_at": row[6], "verification_profile": row[7],
        } for row in head_rows]
        payload = {
            "format": _SNAPSHOT_FORMAT, "created_at": timestamp,
            "records": records, "heads": heads,
        }
        return canonical_json({
            "payload": payload,
            "snapshot_sha256": sha256(_SNAPSHOT_DOMAIN + canonical_json(payload)).hexdigest(),
        })

    @staticmethod
    def verify_snapshot(
        snapshot: bytes, *,
        validators: Mapping[str, VerifierCallback],
        trusted_heads: Mapping[tuple[str, str], VerifierStateHead] | None = None,
    ) -> tuple[VerifierStateHead, ...]:
        """Replay and cryptographically revalidate a portable state snapshot."""
        _canonical_json_bytes(snapshot, "snapshot")
        try:
            envelope = strict_json_loads(snapshot)
            if not isinstance(envelope, dict) or set(envelope) != {"payload", "snapshot_sha256"}:
                raise ValueError("invalid snapshot envelope")
            payload = envelope["payload"]
            if not isinstance(payload, dict) or set(payload) != {"format", "created_at", "records", "heads"}:
                raise ValueError("invalid snapshot payload")
            if payload["format"] != _SNAPSHOT_FORMAT:
                raise ValueError("unsupported snapshot format")
            _utc(payload["created_at"], "snapshot created_at")
            digest = sha256(_SNAPSHOT_DOMAIN + canonical_json(payload)).hexdigest()
            if envelope["snapshot_sha256"] != digest:
                raise ValueError("snapshot digest mismatch")
            if not isinstance(payload["records"], list) or not isinstance(payload["heads"], list):
                raise ValueError("snapshot records and heads must be lists")
            if not isinstance(validators, Mapping):
                raise ValueError("validators must be a mapping")

            records: list[tuple[VerifierStateCandidate, str]] = []
            ordering: list[tuple[str, str, int]] = []
            last: dict[tuple[str, str], VerifierStateHead] = {}
            history_heads: dict[tuple[str, str], dict[int, VerifierStateHead]] = {}
            next_seq: dict[tuple[str, str], int] = {}
            for item in payload["records"]:
                fields = {
                    "domain", "subject_id", "sequence", "object_sha256", "evidence_sha256",
                    "predecessor_sha256", "scope", "canonical_object", "canonical_evidence",
                    "verification_profile", "accepted_at",
                }
                if not isinstance(item, dict) or set(item) != fields:
                    raise ValueError("snapshot record schema mismatch")
                candidate = VerifierStateCandidate(
                    domain=item["domain"], subject_id=item["subject_id"], sequence=item["sequence"],
                    predecessor_sha256=item["predecessor_sha256"], scope=item["scope"],
                    canonical_object=canonical_json(item["canonical_object"]),
                    canonical_evidence=canonical_json(item["canonical_evidence"]),
                    verification_profile=item["verification_profile"],
                )
                _candidate_validate(candidate)
                _utc(item["accepted_at"], "snapshot accepted_at")
                if item["object_sha256"] != candidate.object_sha256:
                    raise ValueError("snapshot object digest mismatch")
                if item["evidence_sha256"] != candidate.evidence_sha256:
                    raise ValueError("snapshot evidence digest mismatch")
                key = (candidate.domain, candidate.subject_id)
                if candidate.sequence != next_seq.get(key, 0) + 1:
                    raise ValueError("snapshot history sequence is discontinuous")
                previous = last.get(key)
                if candidate.predecessor_sha256 != (previous.object_sha256 if previous else None):
                    raise ValueError("snapshot predecessor chain is inconsistent")
                ordering.append((candidate.domain, candidate.subject_id, candidate.sequence))
                records.append((candidate, item["accepted_at"]))
                accepted_head = VerifierStateHead(
                    candidate.domain, candidate.subject_id, candidate.sequence,
                    candidate.object_sha256, candidate.predecessor_sha256, candidate.scope,
                    item["accepted_at"], candidate.verification_profile,
                )
                last[key] = accepted_head
                history_heads.setdefault(key, {})[candidate.sequence] = accepted_head
                next_seq[key] = candidate.sequence
            if ordering != sorted(ordering):
                raise ValueError("snapshot records are not in canonical order")

            replay_heads: dict[tuple[str, str], VerifierStateHead] = {}
            replay_records: dict[tuple[str, str], VerifierStateRecord] = {}
            by_sequence: dict[int, list[tuple[VerifierStateCandidate, str]]] = {}
            for record in records:
                by_sequence.setdefault(record[0].sequence, []).append(record)
            for sequence in sorted(by_sequence):
                generation = by_sequence[sequence]
                batch = tuple(candidate for candidate, _accepted_at in generation)
                context = VerifierValidationContext(
                    heads=MappingProxyType(dict(replay_heads)), batch=batch,
                    records=MappingProxyType(dict(replay_records)),
                )
                for candidate, _accepted_at in generation:
                    callback = validators.get(candidate.domain)
                    if not callable(callback):
                        raise ValueError(f"missing verifier callback for {candidate.domain}")
                    callback(candidate, context)
                for candidate, accepted_at in generation:
                    key = (candidate.domain, candidate.subject_id)
                    replay_heads[key] = VerifierStateHead(
                        candidate.domain, candidate.subject_id, candidate.sequence,
                        candidate.object_sha256, candidate.predecessor_sha256, candidate.scope,
                        accepted_at, candidate.verification_profile,
                    )
                    replay_records[key] = VerifierStateRecord(candidate, accepted_at)

            declared = []
            for item in payload["heads"]:
                fields = {
                    "domain", "subject_id", "sequence", "object_sha256", "predecessor_sha256",
                    "scope", "accepted_at", "verification_profile",
                }
                if not isinstance(item, dict) or set(item) != fields:
                    raise ValueError("snapshot head schema mismatch")
                _utc(item["accepted_at"], "snapshot head accepted_at")
                declared.append(VerifierStateHead(**item))
            if declared != sorted(declared, key=lambda h: (h.domain, h.subject_id)):
                raise ValueError("snapshot heads are not in canonical order")
            expected = sorted(replay_heads.values(), key=lambda h: (h.domain, h.subject_id))
            if declared != expected:
                raise ValueError("snapshot heads do not match verified history")

            # A snapshot checksum cannot establish freshness. Callers that
            # already hold trusted high-water marks pin the history here.
            if trusted_heads is not None:
                if not isinstance(trusted_heads, Mapping):
                    raise ValueError("trusted_heads must be a mapping")
                for key, trusted in trusted_heads.items():
                    if (not isinstance(key, tuple) or len(key) != 2
                            or not isinstance(trusted, VerifierStateHead)
                            or key != (trusted.domain, trusted.subject_id)):
                        raise ValueError("trusted head mapping contains an invalid entry")
                    if (isinstance(trusted.sequence, bool)
                            or not isinstance(trusted.sequence, int) or trusted.sequence < 1):
                        raise ValueError("trusted head sequence must be an integer >= 1")
                    observed = history_heads.get(key, {}).get(trusted.sequence)
                    if observed is None:
                        raise ValueError("snapshot is older than trusted high-water mark")
                    if observed != trusted:
                        raise ValueError("snapshot conflicts with trusted historical checkpoint")
                    latest_head = next(
                        (head for head in expected
                         if (head.domain, head.subject_id) == key),
                        None,
                    )
                    if latest_head is None or latest_head.sequence < trusted.sequence:
                        raise ValueError("snapshot is older than trusted high-water mark")
            return tuple(expected)
        except (AnchorProtocolError, TypeError, KeyError, ValueError) as exc:
            if isinstance(exc, UnifiedVerifierStateError):
                raise
            raise UnifiedVerifierStateError(f"invalid verifier state snapshot: {exc}") from exc


__all__ = [
    "STATE_DOMAINS", "UnifiedVerifierStateError", "UnifiedVerifierStateConflict",
    "VerifierStateHead", "VerifierStateCandidate", "VerifierStateRecord",
    "VerifierValidationContext",
    "UnifiedVerifierStateStore",
]
