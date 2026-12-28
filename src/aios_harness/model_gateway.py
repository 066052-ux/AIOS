"""Provider-neutral model gateway with prompt trust boundaries and H002 budgets (H009)."""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from math import isfinite
from threading import RLock
from time import monotonic
from types import MappingProxyType
from typing import Any, Mapping, Protocol

from .context import ContextEnvelope
from .kernel import ExecutionBudget, ExecutionUsage


class ModelGatewayError(RuntimeError):
    pass


class ModelBudgetExceeded(ModelGatewayError):
    pass


class ModelNotRegistered(ModelGatewayError):
    pass


class MessageRole(str, Enum):
    SYSTEM = "system"
    DEVELOPER = "developer"
    USER = "user"
    ASSISTANT = "assistant"
    CONTEXT = "context"


class TrustBoundary(str, Enum):
    TRUSTED_INSTRUCTION = "trusted_instruction"
    UNTRUSTED_DATA = "untrusted_data"


class ResponseFormat(str, Enum):
    TEXT = "text"
    JSON = "json"


class ModelOutcome(str, Enum):
    SUCCEEDED = "succeeded"
    PARTIAL = "partial"
    FAILED = "failed"
    UNKNOWN = "unknown"


class FinishReason(str, Enum):
    STOP = "stop"
    LENGTH = "length"
    CONTENT_FILTER = "content_filter"
    PROVIDER_ERROR = "provider_error"


def _required(value: str, name: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string")


def _nonnegative_int(value: int, name: str) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{name} must be a non-negative integer")


@dataclass(frozen=True)
class ModelMessage:
    role: MessageRole
    content: str
    trust_boundary: TrustBoundary
    source_ref: str

    def __post_init__(self) -> None:
        if not isinstance(self.role, MessageRole):
            raise ValueError("role must be a MessageRole")
        if not isinstance(self.trust_boundary, TrustBoundary):
            raise ValueError("trust_boundary must be a TrustBoundary")
        if not isinstance(self.content, str):
            raise ValueError("content must be a string")
        _required(self.source_ref, "source_ref")
        privileged = self.role in {MessageRole.SYSTEM, MessageRole.DEVELOPER}
        expected = TrustBoundary.TRUSTED_INSTRUCTION if privileged else TrustBoundary.UNTRUSTED_DATA
        if self.trust_boundary is not expected:
            raise ValueError("message role and trust boundary are inconsistent")


@dataclass(frozen=True)
class ModelRequest:
    task_id: str
    run_id: str
    plan_id: str
    plan_version: int
    step_id: str
    actor_ref: str
    scope: str
    provider_ref: str
    model_ref: str
    messages: tuple[ModelMessage, ...]
    response_format: ResponseFormat
    estimated_input_tokens: int
    max_output_tokens: int
    timeout_seconds: float = 60.0
    context_digest: str | None = None
    context_refs: tuple[str, ...] = ()
    output_schema_ref: str | None = None

    def __post_init__(self) -> None:
        for name in (
            "task_id", "run_id", "plan_id", "step_id", "actor_ref",
            "scope", "provider_ref", "model_ref",
        ):
            _required(getattr(self, name), name)
        if isinstance(self.plan_version, bool) or not isinstance(self.plan_version, int) or self.plan_version < 1:
            raise ValueError("plan_version must be a positive integer")
        if not isinstance(self.response_format, ResponseFormat):
            raise ValueError("response_format must be a ResponseFormat")
        _nonnegative_int(self.estimated_input_tokens, "estimated_input_tokens")
        if isinstance(self.max_output_tokens, bool) or not isinstance(self.max_output_tokens, int) or self.max_output_tokens < 1:
            raise ValueError("max_output_tokens must be a positive integer")
        if isinstance(self.timeout_seconds, bool) or not isinstance(
            self.timeout_seconds, (int, float)
        ) or not isfinite(self.timeout_seconds) or self.timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be finite and positive")
        messages = tuple(self.messages)
        if not messages or any(not isinstance(item, ModelMessage) for item in messages):
            raise ValueError("messages must contain at least one ModelMessage")
        refs = tuple(self.context_refs)
        if any(not isinstance(ref, str) or not ref.strip() for ref in refs) or len(set(refs)) != len(refs):
            raise ValueError("context_refs must be unique non-empty strings")
        message_refs = tuple(item.source_ref for item in messages if item.role is MessageRole.CONTEXT)
        if len(message_refs) != len(set(message_refs)) or set(message_refs) != set(refs):
            raise ValueError("context_refs must exactly match unique context message source references")
        if refs and (not isinstance(self.context_digest, str) or not self.context_digest.strip()):
            raise ValueError("context_digest is required when context messages are present")
        if self.output_schema_ref is not None:
            _required(self.output_schema_ref, "output_schema_ref")
        object.__setattr__(self, "messages", messages)
        object.__setattr__(self, "context_refs", refs)

    @property
    def request_digest(self) -> str:
        payload = {
            "task_id": self.task_id, "run_id": self.run_id, "plan_id": self.plan_id,
            "plan_version": self.plan_version, "step_id": self.step_id,
            "actor_ref": self.actor_ref, "scope": self.scope,
            "provider_ref": self.provider_ref, "model_ref": self.model_ref,
            "messages": [{
                "role": message.role.value, "content": message.content,
                "trust_boundary": message.trust_boundary.value, "source_ref": message.source_ref,
            } for message in self.messages],
            "response_format": self.response_format.value,
            "estimated_input_tokens": self.estimated_input_tokens,
            "max_output_tokens": self.max_output_tokens,
            "timeout_seconds": self.timeout_seconds,
            "context_digest": self.context_digest, "context_refs": list(self.context_refs),
            "output_schema_ref": self.output_schema_ref,
        }
        encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
        return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def context_messages(envelope: ContextEnvelope) -> tuple[ModelMessage, ...]:
    if not isinstance(envelope, ContextEnvelope):
        raise ValueError("envelope must be a ContextEnvelope")
    return tuple(
        ModelMessage(
            role=MessageRole.CONTEXT,
            content=item.content,
            trust_boundary=TrustBoundary.UNTRUSTED_DATA,
            source_ref=item.knowledge_id,
        )
        for item in envelope.items
    )


@dataclass(frozen=True)
class ModelResponse:
    provider_ref: str
    model_ref: str
    request_id: str
    content: str
    finish_reason: FinishReason
    input_tokens: int
    output_tokens: int
    cost_microunits: int = 0
    structured_output: Mapping[str, Any] | None = None

    def __post_init__(self) -> None:
        for name in ("provider_ref", "model_ref", "request_id"):
            _required(getattr(self, name), name)
        if not isinstance(self.content, str):
            raise ValueError("content must be a string")
        if not isinstance(self.finish_reason, FinishReason):
            raise ValueError("finish_reason must be a FinishReason")
        for name in ("input_tokens", "output_tokens", "cost_microunits"):
            _nonnegative_int(getattr(self, name), name)
        if self.structured_output is not None:
            if not isinstance(self.structured_output, Mapping):
                raise ValueError("structured_output must be a mapping")
            try:
                normalized = json.loads(json.dumps(
                    dict(self.structured_output), sort_keys=True, separators=(",", ":"),
                    ensure_ascii=False, allow_nan=False,
                ))
            except (TypeError, ValueError) as exc:
                raise ValueError("structured_output must contain JSON-compatible values") from exc
            object.__setattr__(self, "structured_output", MappingProxyType(normalized))


class ModelProvider(Protocol):
    def generate(self, request: ModelRequest) -> ModelResponse: ...


class ModelRegistry:
    def __init__(self) -> None:
        self._providers: dict[tuple[str, str], ModelProvider] = {}
        self._lock = RLock()

    def register(self, provider_ref: str, model_ref: str, provider: ModelProvider) -> None:
        _required(provider_ref, "provider_ref")
        _required(model_ref, "model_ref")
        if not callable(getattr(provider, "generate", None)):
            raise ValueError("provider must implement generate")
        key = (provider_ref, model_ref)
        with self._lock:
            if key in self._providers:
                raise ValueError("provider/model pair is already registered")
            self._providers[key] = provider

    def resolve(self, provider_ref: str, model_ref: str) -> ModelProvider:
        with self._lock:
            provider = self._providers.get((provider_ref, model_ref))
        if provider is None:
            raise ModelNotRegistered("requested provider/model pair is not registered")
        return provider


@dataclass(frozen=True)
class ModelGatewayResult:
    outcome: ModelOutcome
    request_digest: str
    response: ModelResponse | None
    error_code: str | None
    elapsed_seconds: float

    def __post_init__(self) -> None:
        if not isinstance(self.outcome, ModelOutcome):
            raise ValueError("outcome must be a ModelOutcome")
        _required(self.request_digest, "request_digest")
        if self.response is not None and not isinstance(self.response, ModelResponse):
            raise ValueError("response must be a ModelResponse when supplied")
        if self.error_code is not None:
            _required(self.error_code, "error_code")
        if isinstance(self.elapsed_seconds, bool) or not isinstance(
            self.elapsed_seconds, (int, float)
        ) or not isfinite(self.elapsed_seconds) or self.elapsed_seconds < 0:
            raise ValueError("elapsed_seconds must be finite and non-negative")

    @property
    def trust_boundary(self) -> str:
        return "untrusted_model_output"


class ModelGateway:
    """Calls only explicitly registered providers; never invokes tools or retries."""

    def __init__(self, registry: ModelRegistry) -> None:
        if not isinstance(registry, ModelRegistry):
            raise ValueError("registry must be a ModelRegistry")
        self._registry = registry

    def invoke(
        self, request: ModelRequest, *,
        budget: ExecutionBudget, usage: ExecutionUsage,
    ) -> ModelGatewayResult:
        if not isinstance(request, ModelRequest):
            raise ValueError("request must be a ModelRequest")
        if not isinstance(budget, ExecutionBudget) or not isinstance(usage, ExecutionUsage):
            raise ValueError("budget and usage must be typed H002 contracts")
        if usage.model_turns + 1 > budget.max_model_turns:
            raise ModelBudgetExceeded("model turn budget exhausted before provider invocation")
        reserved_tokens = request.estimated_input_tokens + request.max_output_tokens
        if usage.context_tokens + reserved_tokens > budget.max_context_tokens:
            raise ModelBudgetExceeded("context token budget exhausted before provider invocation")
        provider = self._registry.resolve(request.provider_ref, request.model_ref)
        started = monotonic()
        try:
            response = provider.generate(request)
        except Exception:
            return ModelGatewayResult(
                ModelOutcome.UNKNOWN, request.request_digest, None,
                "PROVIDER_CALL_OUTCOME_UNKNOWN", max(0.0, monotonic() - started),
            )
        elapsed = max(0.0, monotonic() - started)
        if not isinstance(response, ModelResponse):
            return ModelGatewayResult(
                ModelOutcome.FAILED, request.request_digest, None,
                "INVALID_PROVIDER_RESPONSE", elapsed,
            )
        if response.provider_ref != request.provider_ref or response.model_ref != request.model_ref:
            return ModelGatewayResult(
                ModelOutcome.FAILED, request.request_digest, None,
                "PROVIDER_MODEL_IDENTITY_MISMATCH", elapsed,
            )
        if elapsed > request.timeout_seconds:
            return ModelGatewayResult(
                ModelOutcome.UNKNOWN, request.request_digest, response,
                "PROVIDER_TIMEOUT_AFTER_RETURN", elapsed,
            )
        if response.output_tokens > request.max_output_tokens:
            return ModelGatewayResult(
                ModelOutcome.FAILED, request.request_digest, response,
                "OUTPUT_TOKEN_LIMIT_EXCEEDED", elapsed,
            )
        if usage.context_tokens + response.input_tokens + response.output_tokens > budget.max_context_tokens:
            return ModelGatewayResult(
                ModelOutcome.FAILED, request.request_digest, response,
                "ACTUAL_CONTEXT_TOKEN_BUDGET_EXCEEDED", elapsed,
            )
        if request.response_format is ResponseFormat.JSON and response.structured_output is None:
            return ModelGatewayResult(
                ModelOutcome.FAILED, request.request_digest, response,
                "STRUCTURED_OUTPUT_REQUIRED", elapsed,
            )
        outcome = (
            ModelOutcome.PARTIAL
            if response.finish_reason is FinishReason.LENGTH
            else ModelOutcome.SUCCEEDED
            if response.finish_reason is FinishReason.STOP
            else ModelOutcome.FAILED
        )
        error_code = None if outcome is ModelOutcome.SUCCEEDED else f"FINISH_REASON_{response.finish_reason.value.upper()}"
        return ModelGatewayResult(outcome, request.request_digest, response, error_code, elapsed)
