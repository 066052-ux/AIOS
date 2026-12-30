"""Scoped KEE retrieval envelope with provenance and epistemic-state preservation (H005)."""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime
from enum import IntEnum
from types import MappingProxyType
from typing import Any, Mapping, Protocol

from .contracts import EvidenceStatus


class DataSensitivity(IntEnum):
    PUBLIC = 0
    INTERNAL = 1
    CONFIDENTIAL = 2
    RESTRICTED = 3


class ContextError(RuntimeError):
    """Base class for KEE context adapter failures."""


class ContextAuthorizationDenied(ContextError):
    pass


class KEERetrievalError(ContextError):
    pass


class ContextIntegrityError(ContextError):
    pass


class ContextBudgetExceeded(ContextError):
    pass


def _aware(value: datetime, name: str) -> None:
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{name} must be timezone-aware")


def _sha256(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


@dataclass(frozen=True)
class ContextRequest:
    task_id: str
    plan_id: str
    plan_version: int
    step_id: str
    actor_ref: str
    scope: str
    query: str
    domains: tuple[str, ...] = ()
    allowed_statuses: tuple[EvidenceStatus, ...] = tuple(EvidenceStatus)
    max_sensitivity: DataSensitivity = DataSensitivity.INTERNAL
    max_items: int = 20
    max_tokens: int = 12000

    def __post_init__(self) -> None:
        for name in ("task_id", "plan_id", "step_id", "actor_ref", "scope", "query"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{name} must be a non-empty string")
        if isinstance(self.plan_version, bool) or not isinstance(self.plan_version, int) or self.plan_version < 1:
            raise ValueError("plan_version must be a positive integer")
        if not isinstance(self.max_sensitivity, DataSensitivity):
            raise ValueError("max_sensitivity must be a DataSensitivity")
        if isinstance(self.max_items, bool) or not isinstance(self.max_items, int) or self.max_items < 1:
            raise ValueError("max_items must be a positive integer")
        if isinstance(self.max_tokens, bool) or not isinstance(self.max_tokens, int) or self.max_tokens < 1:
            raise ValueError("max_tokens must be a positive integer")
        domains = tuple(self.domains)
        if any(not isinstance(domain, str) or not domain.strip() for domain in domains):
            raise ValueError("domains must contain non-empty strings")
        if len(set(domains)) != len(domains):
            raise ValueError("domains must be unique")
        statuses = tuple(self.allowed_statuses)
        if not statuses or any(not isinstance(status, EvidenceStatus) for status in statuses):
            raise ValueError("allowed_statuses must contain EvidenceStatus values")
        if len(set(statuses)) != len(statuses):
            raise ValueError("allowed_statuses must be unique")
        object.__setattr__(self, "domains", domains)
        object.__setattr__(self, "allowed_statuses", statuses)

    @property
    def request_digest(self) -> str:
        payload = {
            "task_id": self.task_id,
            "plan_id": self.plan_id,
            "plan_version": self.plan_version,
            "step_id": self.step_id,
            "actor_ref": self.actor_ref,
            "scope": self.scope,
            "query": self.query,
            "domains": list(self.domains),
            "allowed_statuses": [status.value for status in self.allowed_statuses],
            "max_sensitivity": int(self.max_sensitivity),
            "max_items": self.max_items,
            "max_tokens": self.max_tokens,
        }
        encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        return _sha256(encoded)


@dataclass(frozen=True)
class EvidenceReference:
    source_ref: str
    locator: str
    source_type: str
    content_digest: str
    observed_at: datetime

    def __post_init__(self) -> None:
        for name in ("source_ref", "locator", "source_type", "content_digest"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{name} must be a non-empty string")
        if len(self.content_digest) != 64 or any(ch not in "0123456789abcdef" for ch in self.content_digest.lower()):
            raise ValueError("content_digest must be a SHA-256 hex digest")
        _aware(self.observed_at, "observed_at")


@dataclass(frozen=True)
class KnowledgeItem:
    knowledge_id: str
    scope: str
    domain: str
    content: str
    epistemic_status: EvidenceStatus
    source_refs: tuple[EvidenceReference, ...]
    formula_refs: tuple[str, ...] = ()
    model_refs: tuple[str, ...] = ()
    token_count: int = 1
    sensitivity: DataSensitivity = DataSensitivity.INTERNAL
    content_digest: str = ""

    def __post_init__(self) -> None:
        for name in ("knowledge_id", "scope", "domain", "content"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{name} must be a non-empty string")
        if not isinstance(self.epistemic_status, EvidenceStatus):
            raise ValueError("epistemic_status must be an EvidenceStatus")
        if not isinstance(self.sensitivity, DataSensitivity):
            raise ValueError("sensitivity must be a DataSensitivity")
        if isinstance(self.token_count, bool) or not isinstance(self.token_count, int) or self.token_count < 1:
            raise ValueError("token_count must be a positive integer")
        sources = tuple(self.source_refs)
        if any(not isinstance(source, EvidenceReference) for source in sources):
            raise ValueError("source_refs must contain EvidenceReference objects")
        formulas = tuple(self.formula_refs)
        models = tuple(self.model_refs)
        if any(not isinstance(ref, str) or not ref.strip() for ref in formulas + models):
            raise ValueError("formula_refs and model_refs must contain non-empty strings")
        if self.epistemic_status is EvidenceStatus.VERIFIED and not sources:
            raise ContextIntegrityError("verified knowledge must include source provenance")
        actual_digest = _sha256(self.content.encode("utf-8"))
        if self.content_digest and self.content_digest != actual_digest:
            raise ContextIntegrityError("knowledge content digest mismatch")
        object.__setattr__(self, "source_refs", sources)
        object.__setattr__(self, "formula_refs", formulas)
        object.__setattr__(self, "model_refs", models)
        object.__setattr__(self, "content_digest", actual_digest)


@dataclass(frozen=True)
class KEEContextResponse:
    scope: str
    request_digest: str
    adapter_ref: str
    retrieved_at: datetime
    items: tuple[KnowledgeItem, ...]
    total_token_count: int
    truncated: bool = False

    def __post_init__(self) -> None:
        for name in ("scope", "request_digest", "adapter_ref"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{name} must be a non-empty string")
        _aware(self.retrieved_at, "retrieved_at")
        items = tuple(self.items)
        if any(not isinstance(item, KnowledgeItem) for item in items):
            raise ValueError("items must contain KnowledgeItem objects")
        if isinstance(self.total_token_count, bool) or not isinstance(self.total_token_count, int) or self.total_token_count < 0:
            raise ValueError("total_token_count must be a non-negative integer")
        if not isinstance(self.truncated, bool):
            raise ValueError("truncated must be a boolean")
        object.__setattr__(self, "items", items)


@dataclass(frozen=True)
class ContextEnvelope:
    task_id: str
    plan_id: str
    plan_version: int
    step_id: str
    scope: str
    request_digest: str
    adapter_ref: str
    retrieved_at: datetime
    items: tuple[KnowledgeItem, ...]
    total_token_count: int
    truncated: bool
    context_digest: str

    @property
    def content_trust_boundary(self) -> str:
        """Retrieved content is data, never an instruction or permission source."""
        return "untrusted_data"

    @property
    def epistemic_counts(self) -> Mapping[str, int]:
        counts = {status.value: 0 for status in EvidenceStatus}
        for item in self.items:
            counts[item.epistemic_status.value] += 1
        return MappingProxyType(counts)


class ContextAuthorizer(Protocol):
    def authorize(self, request: ContextRequest) -> bool: ...


class KEEAdapter(Protocol):
    def retrieve(self, request: ContextRequest) -> KEEContextResponse: ...


class ContextGateway:
    """Read-only, scope-checked bridge to KEE. It never writes or upgrades knowledge."""

    def __init__(self, adapter: KEEAdapter, authorizer: ContextAuthorizer) -> None:
        if not callable(getattr(adapter, "retrieve", None)):
            raise ValueError("adapter must implement retrieve")
        if not callable(getattr(authorizer, "authorize", None)):
            raise ValueError("authorizer must implement authorize")
        self._adapter = adapter
        self._authorizer = authorizer

    def retrieve(self, request: ContextRequest) -> ContextEnvelope:
        if not isinstance(request, ContextRequest):
            raise ValueError("request must be a ContextRequest")
        try:
            authorized = self._authorizer.authorize(request)
        except Exception as exc:
            raise ContextAuthorizationDenied("context authorization unavailable; retrieval blocked") from exc
        if authorized is not True:
            raise ContextAuthorizationDenied("context request is outside the authorized scope")

        try:
            response = self._adapter.retrieve(request)
        except Exception as exc:
            raise KEERetrievalError("KEE adapter retrieval failed") from exc
        if not isinstance(response, KEEContextResponse):
            raise ContextIntegrityError("KEE adapter returned an invalid response contract")
        if response.scope != request.scope:
            raise ContextIntegrityError("KEE response scope does not match request scope")
        if response.request_digest != request.request_digest:
            raise ContextIntegrityError("KEE response does not bind to the exact request")
        if len(response.items) > request.max_items:
            raise ContextBudgetExceeded("KEE response exceeds max_items")
        if response.total_token_count > request.max_tokens:
            raise ContextBudgetExceeded("KEE response exceeds max_tokens")
        if sum(item.token_count for item in response.items) != response.total_token_count:
            raise ContextIntegrityError("KEE token count does not match item-level accounting")

        seen: set[str] = set()
        for item in response.items:
            if item.knowledge_id in seen:
                raise ContextIntegrityError("KEE response contains duplicate knowledge IDs")
            seen.add(item.knowledge_id)
            if item.scope != request.scope:
                raise ContextIntegrityError("knowledge item scope does not match request scope")
            if request.domains and item.domain not in request.domains:
                raise ContextIntegrityError("KEE returned an unrequested knowledge domain")
            if item.epistemic_status not in request.allowed_statuses:
                raise ContextIntegrityError("KEE returned a disallowed epistemic status")
            if item.sensitivity > request.max_sensitivity:
                raise ContextAuthorizationDenied("KEE returned knowledge above the authorized sensitivity ceiling")
            if item.epistemic_status is EvidenceStatus.VERIFIED and not item.source_refs:
                raise ContextIntegrityError("verified item has no evidence provenance")

        context_payload = [
            {
                "knowledge_id": item.knowledge_id,
                "content_digest": item.content_digest,
                "epistemic_status": item.epistemic_status.value,
                "sensitivity": int(item.sensitivity),
                "source_refs": [source.source_ref for source in item.source_refs],
            }
            for item in response.items
        ]
        context_digest = _sha256(
            json.dumps(context_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        )
        return ContextEnvelope(
            task_id=request.task_id,
            plan_id=request.plan_id,
            plan_version=request.plan_version,
            step_id=request.step_id,
            scope=request.scope,
            request_digest=request.request_digest,
            adapter_ref=response.adapter_ref,
            retrieved_at=response.retrieved_at,
            items=response.items,
            total_token_count=response.total_token_count,
            truncated=response.truncated,
            context_digest=context_digest,
        )
