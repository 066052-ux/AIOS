"""End-to-end F7K writer-fencing reference adapter.

This module composes the coordinator's injected provider callbacks with the
per-writer SQLite reference store. It is for deterministic integration tests
and local demonstrations only: it is not a production token authority,
consensus system, cryptographic receipt service, or distributed executor.
"""
from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from kee.writer_fencing import SQLiteWriterFenceStore


class WriterFenceE2EError(RuntimeError):
    """A reference writer could not enforce the requested fencing token."""


def _receipt_digest(receipt: Mapping[str, object]) -> str:
    payload = {key: value for key, value in receipt.items()
               if key != "reference_receipt_digest"}
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"),
                         ensure_ascii=False, allow_nan=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


class WriterFenceE2EAdapter:
    """Bind coordinator callbacks to one local fence store per writer.

    `issue_token` and `token_is_current` must be supplied by the caller.
    Tests may provide an in-memory monotonic fake; production must supply a
    separately operated linearizable authority and authenticated provider
    contracts. Receipts generated here are integrity checksums, not signatures.
    """

    def __init__(
        self,
        *,
        writer_stores: Mapping[str, SQLiteWriterFenceStore],
        issue_token: Callable[..., int],
        token_is_current: Callable[..., bool],
        accepted_at: str,
    ) -> None:
        if not writer_stores or any(not isinstance(k, str) or not k
                                    for k in writer_stores):
            raise ValueError("writer_stores must have non-empty writer identities")
        if not callable(issue_token) or not callable(token_is_current):
            raise ValueError("token authority callbacks are required")
        if not isinstance(accepted_at, str) or not accepted_at:
            raise ValueError("accepted_at must be a non-empty string")
        self.writer_stores = dict(writer_stores)
        self.writer_ids = tuple(sorted(self.writer_stores))
        self._issue_token = issue_token
        self._token_is_current = token_is_current
        self.accepted_at = accepted_at

    def issue_token(self, **scope: object) -> int:
        return self._issue_token(**scope)

    def verify_token(self, **scope: object) -> bool:
        return self._token_is_current(**scope) is True

    def execute(self, **request: object) -> dict[str, object]:
        tenant_ref = request.get("tenant_ref")
        stream_ref = request.get("stream_ref")
        drill_id = request.get("idempotency_key")
        target_region = request.get("target_region")
        token = request.get("fencing_token")
        expected_digest = request.get("expected_state_digest")
        if not all(isinstance(x, str) and x for x in
                   (tenant_ref, stream_ref, drill_id, target_region, expected_digest)):
            raise WriterFenceE2EError("executor request scope is incomplete")
        if not isinstance(token, int) or isinstance(token, bool) or token <= 0:
            raise WriterFenceE2EError("executor fencing token is invalid")
        drill_id = drill_id.removeprefix("kee-m052-failover:")

        receipts: list[dict[str, object]] = []
        # Advance every write-capable target before treating the target as writable.
        for writer_id in self.writer_ids:
            store = self.writer_stores[writer_id]
            accepted = store.advance(
                tenant_ref=tenant_ref, stream_ref=stream_ref, writer_id=writer_id,
                fencing_token=token, drill_id=drill_id, accepted_at=self.accepted_at,
            )
            if accepted is not True:
                raise WriterFenceE2EError(f"writer {writer_id} did not advance to the new token")

        # Independently check each writer's current fence before issuing a receipt.
        for writer_id in self.writer_ids:
            store = self.writer_stores[writer_id]
            if store.authorize_write(
                tenant_ref=tenant_ref, stream_ref=stream_ref, writer_id=writer_id,
                fencing_token=token, drill_id=drill_id,
            ) is not True:
                raise WriterFenceE2EError(f"writer {writer_id} failed current-token authorization")
            receipt: dict[str, object] = {
                "writer_id": writer_id,
                "tenant_ref": tenant_ref,
                "stream_ref": stream_ref,
                "drill_id": drill_id,
                "target_region": target_region,
                "fencing_token": token,
            }
            receipt["reference_receipt_digest"] = _receipt_digest(receipt)
            receipts.append(receipt)

        # This is a deterministic test outcome, not a real state migration.
        post_digest = hashlib.sha256(
            f"{expected_digest}:{target_region}:{token}:{drill_id}".encode("utf-8")
        ).hexdigest()
        return {
            "status": "completed",
            "pre_state_digest": expected_digest,
            "post_state_digest": post_digest,
            "outcome_ref": f"reference-e2e:{drill_id}",
            "writer_fencing_receipts": receipts,
            "rto_seconds": 1,
            "rpo_seconds": 0,
        }

    def verify_receipts(
        self,
        *,
        receipts: Sequence[Mapping[str, object]],
        required_writer_targets: Sequence[str],
        tenant_ref: str,
        stream_ref: str,
        drill_id: str,
        target_region: str,
        fencing_token: int,
    ) -> bool:
        if sorted(required_writer_targets) != list(self.writer_ids):
            return False
        if len(receipts) != len(self.writer_ids):
            return False
        seen: set[str] = set()
        for receipt in receipts:
            writer_id = receipt.get("writer_id")
            if not isinstance(writer_id, str) or writer_id in seen:
                return False
            seen.add(writer_id)
            if writer_id not in self.writer_stores:
                return False
            expected_scope = {
                "tenant_ref": tenant_ref, "stream_ref": stream_ref,
                "drill_id": drill_id, "target_region": target_region,
                "fencing_token": fencing_token,
            }
            if any(receipt.get(key) != value for key, value in expected_scope.items()):
                return False
            if receipt.get("reference_receipt_digest") != _receipt_digest(receipt):
                return False
            if self.writer_stores[writer_id].authorize_write(
                tenant_ref=tenant_ref, stream_ref=stream_ref, writer_id=writer_id,
                fencing_token=fencing_token, drill_id=drill_id,
            ) is not True:
                return False
        return seen == set(self.writer_ids)


__all__ = ["WriterFenceE2EAdapter", "WriterFenceE2EError"]
