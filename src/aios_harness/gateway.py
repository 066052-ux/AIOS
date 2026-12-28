"""Fail-closed tool registry, permission gateway, and result normalization (H003)."""
from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from math import isfinite
from threading import RLock
from typing import Any, Mapping, Protocol

from .contracts import SideEffectClass, ToolCall, ToolOutcome, ToolResult


class GatewayError(RuntimeError):
    """Base class for tool gateway failures."""


class ToolNotFound(GatewayError):
    pass


class ToolSchemaError(GatewayError):
    pass


class PermissionDenied(GatewayError):
    pass


class ApprovalRequired(GatewayError):
    pass


class PermissionUnavailable(GatewayError):
    pass


class PermissionDecisionInvalid(GatewayError):
    pass


class AdapterTimeout(GatewayError):
    """Adapter reports that its invocation timed out."""


class AdapterFailure(GatewayError):
    """Sanitized adapter failure metadata; never pass raw secret-bearing messages."""

    def __init__(self, error_code: str = "ADAPTER_FAILURE", *, retryable: bool = False):
        super().__init__(error_code)
        self.error_code = error_code
        self.retryable = bool(retryable)


class PermissionEffect(str, Enum):
    ALLOW = "allow"
    DENY = "deny"
    REQUIRE_APPROVAL = "require_approval"


@dataclass(frozen=True)
class ToolSpec:
    tool_name: str
    tool_version: str
    action: str
    argument_schema: Mapping[str, Any]
    side_effect_class: SideEffectClass = SideEffectClass.NONE
    timeout_seconds: float = 30.0
    idempotency_supported: bool = False

    def __post_init__(self) -> None:
        for name in ("tool_name", "tool_version", "action"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{name} must be a non-empty string")
        if not isinstance(self.argument_schema, Mapping):
            raise ValueError("argument_schema must be a JSON Schema object")
        if self.argument_schema.get("type") != "object":
            raise ValueError("tool argument_schema root type must be object")
        if not isinstance(self.argument_schema.get("properties", {}), Mapping):
            raise ValueError("argument_schema properties must be an object")
        required = self.argument_schema.get("required", [])
        if not isinstance(required, (tuple, list)) or any(not isinstance(x, str) for x in required):
            raise ValueError("argument_schema required must be a list of strings")
        unknown_required = set(required) - set(self.argument_schema.get("properties", {}))
        if unknown_required:
            raise ValueError(f"required fields missing from properties: {sorted(unknown_required)}")
        if isinstance(self.timeout_seconds, bool) or not isinstance(
            self.timeout_seconds, (int, float)
        ) or not isfinite(self.timeout_seconds) or self.timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be finite and positive")
        if not isinstance(self.side_effect_class, SideEffectClass):
            raise ValueError("side_effect_class must be a SideEffectClass")
        if not isinstance(self.idempotency_supported, bool):
            raise ValueError("idempotency_supported must be a boolean")
        object.__setattr__(self, "argument_schema", dict(self.argument_schema))


@dataclass(frozen=True)
class ToolRequest:
    task_id: str
    plan_id: str
    plan_version: int
    step_id: str
    actor_ref: str
    scope: str
    tool_name: str
    tool_version: str
    action: str
    arguments: Mapping[str, Any]
    resource_ref: str = "scope"
    idempotency_key: str | None = None
    approval_ref: str | None = None

    def __post_init__(self) -> None:
        for name in (
            "task_id", "plan_id", "step_id", "actor_ref", "scope", "tool_name",
            "tool_version", "action", "resource_ref",
        ):
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{name} must be a non-empty string")
        if isinstance(self.plan_version, bool) or not isinstance(self.plan_version, int) or self.plan_version < 1:
            raise ValueError("plan_version must be a positive integer")
        if not isinstance(self.arguments, Mapping):
            raise ValueError("arguments must be an object")
        object.__setattr__(self, "arguments", dict(self.arguments))
        for name in ("idempotency_key", "approval_ref"):
            value = getattr(self, name)
            if value is not None and (not isinstance(value, str) or not value.strip()):
                raise ValueError(f"{name} must be a non-empty string when supplied")


@dataclass(frozen=True)
class PermissionRequest:
    task_id: str
    plan_id: str
    plan_version: int
    step_id: str
    actor_ref: str
    scope: str
    tool_name: str
    tool_version: str
    action: str
    resource_ref: str
    side_effect_class: SideEffectClass
    arguments_digest: str

    def __post_init__(self) -> None:
        for name in (
            "task_id", "plan_id", "step_id", "actor_ref", "scope",
            "tool_name", "tool_version", "action", "resource_ref", "arguments_digest",
        ):
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{name} must be a non-empty string")
        if isinstance(self.plan_version, bool) or not isinstance(self.plan_version, int) or self.plan_version < 1:
            raise ValueError("plan_version must be a positive integer")
        if not isinstance(self.side_effect_class, SideEffectClass):
            raise ValueError("side_effect_class must be a SideEffectClass")

    @property
    def request_digest(self) -> str:
        binding = {
            "task_id": self.task_id,
            "plan_id": self.plan_id,
            "plan_version": self.plan_version,
            "step_id": self.step_id,
            "actor_ref": self.actor_ref,
            "scope": self.scope,
            "tool_name": self.tool_name,
            "tool_version": self.tool_version,
            "action": self.action,
            "resource_ref": self.resource_ref,
            "side_effect_class": self.side_effect_class.value,
            "arguments_digest": self.arguments_digest,
        }
        encoded = json.dumps(binding, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()


@dataclass(frozen=True)
class PermissionDecision:
    decision_ref: str
    effect: PermissionEffect
    reason_code: str
    request_digest: str
    plan_id: str
    plan_version: int
    actor_ref: str
    scope: str
    tool_name: str
    action: str
    resource_ref: str

    def __post_init__(self) -> None:
        for name in (
            "decision_ref", "reason_code", "request_digest", "actor_ref",
            "scope", "tool_name", "action", "resource_ref", "plan_id",
        ):
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{name} must be a non-empty string")
        if isinstance(self.plan_version, bool) or not isinstance(self.plan_version, int) or self.plan_version < 1:
            raise ValueError("plan_version must be a positive integer")
        if not isinstance(self.effect, PermissionEffect):
            raise ValueError("effect must be a PermissionEffect")


@dataclass(frozen=True)
class AdapterResult:
    outcome: ToolOutcome
    normalized_output_ref: str | None = None
    provider_operation_ref: str | None = None
    error_code: str | None = None
    retryable: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.outcome, ToolOutcome):
            raise ValueError("outcome must be a ToolOutcome")
        if not isinstance(self.retryable, bool):
            raise ValueError("retryable must be a boolean")
        for name in ("normalized_output_ref", "provider_operation_ref", "error_code"):
            value = getattr(self, name)
            if value is not None and (not isinstance(value, str) or not value.strip()):
                raise ValueError(f"{name} must be a non-empty string when supplied")


@dataclass(frozen=True)
class GatewayResult:
    call: ToolCall
    result: ToolResult


class ToolAdapter(Protocol):
    def invoke(self, call: ToolCall, *, timeout_seconds: float) -> AdapterResult: ...


class PermissionEvaluator(Protocol):
    def evaluate(self, request: PermissionRequest) -> PermissionDecision: ...


class ApprovalVerifier(Protocol):
    def verify(
        self, approval_ref: str, request: PermissionRequest,
        decision: PermissionDecision,
    ) -> bool: ...


class ToolRegistry:
    """Versioned adapter registry. A tool/action/version tuple is unique."""

    def __init__(self) -> None:
        self._items: dict[tuple[str, str, str], tuple[ToolSpec, ToolAdapter]] = {}
        self._lock = RLock()

    def register(self, spec: ToolSpec, adapter: ToolAdapter) -> None:
        if not isinstance(spec, ToolSpec):
            raise ValueError("spec must be a ToolSpec")
        if not callable(getattr(adapter, "invoke", None)):
            raise ValueError("adapter must implement invoke")
        key = (spec.tool_name, spec.tool_version, spec.action)
        with self._lock:
            if key in self._items:
                raise ValueError(f"tool adapter already registered: {key}")
            self._items[key] = (spec, adapter)

    def resolve(self, tool_name: str, tool_version: str, action: str) -> tuple[ToolSpec, ToolAdapter]:
        key = (tool_name, tool_version, action)
        with self._lock:
            item = self._items.get(key)
        if item is None:
            raise ToolNotFound(f"tool adapter not registered: {tool_name}@{tool_version}:{action}")
        return item


def _json_digest(arguments: Mapping[str, Any]) -> str:
    try:
        encoded = json.dumps(
            arguments, sort_keys=True, separators=(",", ":"),
            ensure_ascii=False, allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ToolSchemaError("tool arguments must be JSON-compatible values") from exc
    return hashlib.sha256(encoded).hexdigest()


def _matches_type(value: Any, expected: str) -> bool:
    if expected == "object":
        return isinstance(value, Mapping)
    if expected == "array":
        return isinstance(value, (list, tuple))
    if expected == "string":
        return isinstance(value, str)
    if expected == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool) and isfinite(value)
    if expected == "boolean":
        return isinstance(value, bool)
    if expected == "null":
        return value is None
    raise ToolSchemaError(f"unsupported schema type: {expected}")


def _validate_value(value: Any, schema: Mapping[str, Any], path: str) -> None:
    expected = schema.get("type")
    if expected is not None:
        if isinstance(expected, list):
            if not any(_matches_type(value, item) for item in expected):
                raise ToolSchemaError(f"{path} has an invalid type")
        elif not _matches_type(value, expected):
            raise ToolSchemaError(f"{path} must be {expected}")

    if "enum" in schema and value not in schema["enum"]:
        raise ToolSchemaError(f"{path} is not an allowed value")

    if isinstance(value, str):
        if len(value) < schema.get("minLength", 0):
            raise ToolSchemaError(f"{path} is shorter than minLength")
        if "maxLength" in schema and len(value) > schema["maxLength"]:
            raise ToolSchemaError(f"{path} exceeds maxLength")

    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if "minimum" in schema and value < schema["minimum"]:
            raise ToolSchemaError(f"{path} is below minimum")
        if "maximum" in schema and value > schema["maximum"]:
            raise ToolSchemaError(f"{path} exceeds maximum")

    if isinstance(value, Mapping):
        properties = schema.get("properties", {})
        required = schema.get("required", [])
        missing = set(required) - set(value)
        if missing:
            raise ToolSchemaError(f"{path} is missing required fields: {sorted(missing)}")
        additional = schema.get("additionalProperties", False)
        for key, item in value.items():
            if key in properties:
                _validate_value(item, properties[key], f"{path}.{key}")
            elif additional is False:
                raise ToolSchemaError(f"{path} contains undeclared field: {key}")
            elif isinstance(additional, Mapping):
                _validate_value(item, additional, f"{path}.{key}")

    if isinstance(value, (list, tuple)):
        if len(value) < schema.get("minItems", 0):
            raise ToolSchemaError(f"{path} has fewer than minItems")
        if "maxItems" in schema and len(value) > schema["maxItems"]:
            raise ToolSchemaError(f"{path} exceeds maxItems")
        item_schema = schema.get("items")
        if item_schema is not None:
            for index, item in enumerate(value):
                _validate_value(item, item_schema, f"{path}[{index}]")
        if schema.get("uniqueItems", False):
            try:
                if len({json.dumps(item, sort_keys=True, allow_nan=False) for item in value}) != len(value):
                    raise ToolSchemaError(f"{path} contains duplicate items")
            except (TypeError, ValueError) as exc:
                raise ToolSchemaError(f"{path} contains non-JSON items") from exc


def _validate_arguments(arguments: Mapping[str, Any], schema: Mapping[str, Any]) -> None:
    _validate_value(arguments, schema, "$")



@dataclass(frozen=True)
class PreparedToolCall:
    """Gateway-issued, process-local permission decision awaiting execution."""

    prepared_ref: str
    request: ToolRequest
    permission_request: PermissionRequest
    decision: PermissionDecision
    prepared_at: datetime

    def __post_init__(self) -> None:
        if not isinstance(self.prepared_ref, str) or not self.prepared_ref.strip():
            raise ValueError("prepared_ref must be a non-empty string")
        if not isinstance(self.request, ToolRequest):
            raise ValueError("request must be a ToolRequest")
        if not isinstance(self.permission_request, PermissionRequest):
            raise ValueError("permission_request must be a PermissionRequest")
        if not isinstance(self.decision, PermissionDecision):
            raise ValueError("decision must be a PermissionDecision")
        if not isinstance(self.prepared_at, datetime) or self.prepared_at.tzinfo is None or self.prepared_at.utcoffset() is None:
            raise ValueError("prepared_at must be timezone-aware")


class ToolGateway:
    """The only H003 path from a planned ToolRequest to a registered adapter."""

    def __init__(
        self,
        registry: ToolRegistry,
        permission_evaluator: PermissionEvaluator,
        *,
        approval_verifier: ApprovalVerifier | None = None,
        max_prepared_calls: int = 256,
        prepared_ttl_seconds: float = 300.0,
    ) -> None:
        if not isinstance(registry, ToolRegistry):
            raise ValueError("registry must be a ToolRegistry")
        if not callable(getattr(permission_evaluator, "evaluate", None)):
            raise ValueError("permission_evaluator must implement evaluate")
        if approval_verifier is not None and not callable(getattr(approval_verifier, "verify", None)):
            raise ValueError("approval_verifier must implement verify")
        if isinstance(max_prepared_calls, bool) or not isinstance(max_prepared_calls, int) or max_prepared_calls < 1:
            raise ValueError("max_prepared_calls must be a positive integer")
        if isinstance(prepared_ttl_seconds, bool) or not isinstance(prepared_ttl_seconds, (int, float)) or not isfinite(prepared_ttl_seconds) or prepared_ttl_seconds <= 0:
            raise ValueError("prepared_ttl_seconds must be finite and positive")
        self._registry = registry
        self._permission_evaluator = permission_evaluator
        self._approval_verifier = approval_verifier
        self._max_prepared_calls = max_prepared_calls
        self._prepared_ttl_seconds = float(prepared_ttl_seconds)
        self._prepared_calls: dict[str, tuple[PreparedToolCall, ToolSpec, ToolAdapter]] = {}
        self._lock = RLock()

    def prepare(self, request: ToolRequest) -> PreparedToolCall:
        """Validate and evaluate permission once, without invoking the adapter."""
        if not isinstance(request, ToolRequest):
            raise ValueError("request must be a ToolRequest")
        spec, adapter = self._registry.resolve(
            request.tool_name, request.tool_version, request.action
        )
        _validate_arguments(request.arguments, spec.argument_schema)
        if (
            spec.side_effect_class is not SideEffectClass.NONE
            and spec.idempotency_supported
            and request.idempotency_key is None
        ):
            raise ToolSchemaError("this adapter supports idempotency and requires an idempotency_key")
        try:
            safe_arguments = json.loads(json.dumps(
                request.arguments, sort_keys=True, separators=(",", ":"),
                ensure_ascii=False, allow_nan=False,
            ))
        except (TypeError, ValueError) as exc:
            raise ToolSchemaError("tool arguments must be JSON-compatible values") from exc
        safe_request = ToolRequest(
            task_id=request.task_id, plan_id=request.plan_id,
            plan_version=request.plan_version, step_id=request.step_id,
            actor_ref=request.actor_ref, scope=request.scope,
            tool_name=request.tool_name, tool_version=request.tool_version,
            action=request.action, arguments=safe_arguments,
            resource_ref=request.resource_ref, idempotency_key=request.idempotency_key,
            approval_ref=request.approval_ref,
        )
        permission_request = PermissionRequest(
            task_id=safe_request.task_id, plan_id=safe_request.plan_id,
            plan_version=safe_request.plan_version, step_id=safe_request.step_id,
            actor_ref=safe_request.actor_ref, scope=safe_request.scope,
            tool_name=safe_request.tool_name, tool_version=safe_request.tool_version,
            action=safe_request.action, resource_ref=safe_request.resource_ref,
            side_effect_class=spec.side_effect_class,
            arguments_digest=_json_digest(safe_request.arguments),
        )
        try:
            decision = self._permission_evaluator.evaluate(permission_request)
        except Exception as exc:
            raise PermissionUnavailable("permission evaluation unavailable; tool call blocked") from exc
        self._validate_decision(decision, permission_request)
        if decision.effect is PermissionEffect.DENY:
            raise PermissionDenied(decision.reason_code)
        if (
            spec.side_effect_class is SideEffectClass.CONSEQUENTIAL
            and decision.effect is not PermissionEffect.REQUIRE_APPROVAL
        ):
            raise PermissionDecisionInvalid("consequential side effects must require explicit approval")
        prepared = PreparedToolCall(
            prepared_ref=uuid.uuid4().hex, request=safe_request,
            permission_request=permission_request, decision=decision,
            prepared_at=datetime.now(timezone.utc),
        )
        with self._lock:
            if len(self._prepared_calls) >= self._max_prepared_calls:
                raise GatewayError("prepared-call capacity reached; pending calls require explicit resolution")
            self._prepared_calls[prepared.prepared_ref] = (prepared, spec, adapter)
        return prepared

    def discard_prepared(self, prepared: PreparedToolCall) -> bool:
        """Explicitly discard a pending in-process prepared call without execution."""
        if not isinstance(prepared, PreparedToolCall):
            raise ValueError("prepared must be a PreparedToolCall")
        with self._lock:
            stored = self._prepared_calls.get(prepared.prepared_ref)
            if stored is None or stored[0] is not prepared:
                return False
            del self._prepared_calls[prepared.prepared_ref]
            return True

    def invoke_prepared(
        self, prepared: PreparedToolCall, *, approval_ref: str | None = None
    ) -> GatewayResult:
        """Consume a gateway-issued prepared call and invoke its adapter once."""
        if not isinstance(prepared, PreparedToolCall):
            raise ValueError("prepared must be a PreparedToolCall")
        selected_approval = approval_ref if approval_ref is not None else prepared.request.approval_ref
        with self._lock:
            stored = self._prepared_calls.get(prepared.prepared_ref)
            if stored is None or stored[0] is not prepared:
                raise PermissionDecisionInvalid("prepared call is unknown, already consumed, or issued by another gateway")
            _, spec, adapter = stored
            age_seconds = (datetime.now(timezone.utc) - prepared.prepared_at).total_seconds()
            if age_seconds < 0 or age_seconds > self._prepared_ttl_seconds:
                del self._prepared_calls[prepared.prepared_ref]
                raise PermissionDecisionInvalid("prepared permission decision expired; prepare a new request")
            request = prepared.request
            _validate_arguments(request.arguments, spec.argument_schema)
            if _json_digest(request.arguments) != prepared.permission_request.arguments_digest:
                raise PermissionDecisionInvalid("prepared arguments changed after permission evaluation")
            expected = (
                request.task_id, request.plan_id, request.plan_version, request.step_id,
                request.actor_ref, request.scope, request.tool_name, request.tool_version,
                request.action, request.resource_ref, spec.side_effect_class,
            )
            actual = (
                prepared.permission_request.task_id, prepared.permission_request.plan_id,
                prepared.permission_request.plan_version, prepared.permission_request.step_id,
                prepared.permission_request.actor_ref, prepared.permission_request.scope,
                prepared.permission_request.tool_name, prepared.permission_request.tool_version,
                prepared.permission_request.action, prepared.permission_request.resource_ref,
                prepared.permission_request.side_effect_class,
            )
            if expected != actual:
                raise PermissionDecisionInvalid("prepared request no longer matches its permission binding")
            self._validate_decision(prepared.decision, prepared.permission_request)
            if prepared.decision.effect is PermissionEffect.REQUIRE_APPROVAL:
                if not selected_approval or self._approval_verifier is None:
                    raise ApprovalRequired("an action-scoped approval is required")
                try:
                    approved = self._approval_verifier.verify(
                        selected_approval, prepared.permission_request, prepared.decision
                    )
                except Exception as exc:
                    raise ApprovalRequired("approval verification unavailable; tool call blocked") from exc
                if approved is not True:
                    raise ApprovalRequired("approval is missing, expired, or does not match this action")
            elif prepared.decision.effect is not PermissionEffect.ALLOW:
                raise PermissionDecisionInvalid("prepared permission decision is not executable")
            # Claim before adapter invocation. Uncertain outcomes cannot replay.
            del self._prepared_calls[prepared.prepared_ref]

        call = ToolCall(
            call_id=uuid.uuid4().hex, task_id=request.task_id, step_id=request.step_id,
            tool_name=request.tool_name, tool_version=request.tool_version,
            action=request.action, arguments=dict(request.arguments),
            permission_decision_ref=prepared.decision.decision_ref,
            idempotency_key=request.idempotency_key,
            approval_ref=selected_approval if prepared.decision.effect is PermissionEffect.REQUIRE_APPROVAL else None,
        )
        started = datetime.now(timezone.utc)
        try:
            adapter_result = adapter.invoke(call, timeout_seconds=spec.timeout_seconds)
            completed = datetime.now(timezone.utc)
            if not isinstance(adapter_result, AdapterResult):
                raise GatewayError("adapter returned an invalid result contract")
            retryable = (
                adapter_result.retryable
                and adapter_result.outcome is ToolOutcome.FAILED
                and spec.side_effect_class is SideEffectClass.NONE
            )
            normalized = ToolResult(
                call_id=call.call_id, outcome=adapter_result.outcome,
                started_at=started, completed_at=completed, retryable=retryable,
                error_code=adapter_result.error_code,
                normalized_output_ref=adapter_result.normalized_output_ref,
                provider_operation_ref=adapter_result.provider_operation_ref,
            )
            return GatewayResult(call, normalized)
        except AdapterTimeout:
            completed = datetime.now(timezone.utc)
            outcome = ToolOutcome.UNKNOWN if spec.side_effect_class is not SideEffectClass.NONE else ToolOutcome.FAILED
            return GatewayResult(call, ToolResult(
                call_id=call.call_id, outcome=outcome, started_at=started,
                completed_at=completed, retryable=False, error_code="TOOL_TIMEOUT",
            ))
        except Exception as exc:
            completed = datetime.now(timezone.utc)
            outcome = ToolOutcome.UNKNOWN if spec.side_effect_class is not SideEffectClass.NONE else ToolOutcome.FAILED
            retryable = isinstance(exc, AdapterFailure) and exc.retryable and spec.side_effect_class is SideEffectClass.NONE
            error_code = exc.error_code if isinstance(exc, AdapterFailure) else "ADAPTER_ERROR"
            return GatewayResult(call, ToolResult(
                call_id=call.call_id, outcome=outcome, started_at=started,
                completed_at=completed, retryable=retryable, error_code=error_code,
            ))

    def invoke(self, request: ToolRequest) -> GatewayResult:
        """Compatibility path: prepare and immediately invoke a tool request."""
        prepared = self.prepare(request)
        if prepared.decision.effect is PermissionEffect.REQUIRE_APPROVAL and request.approval_ref is None:
            self.discard_prepared(prepared)
            raise ApprovalRequired("an action-scoped approval is required")
        try:
            return self.invoke_prepared(prepared, approval_ref=request.approval_ref)
        except ApprovalRequired:
            self.discard_prepared(prepared)
            raise

    @staticmethod
    def _validate_decision(
        decision: PermissionDecision, request: PermissionRequest
    ) -> None:
        if not isinstance(decision, PermissionDecision):
            raise PermissionDecisionInvalid("permission evaluator returned an invalid decision")
        expected = (
            request.plan_id, request.plan_version, request.actor_ref, request.scope,
            request.tool_name, request.action, request.resource_ref, request.request_digest,
        )
        actual = (
            decision.plan_id, decision.plan_version, decision.actor_ref, decision.scope,
            decision.tool_name, decision.action, decision.resource_ref, decision.request_digest,
        )
        if actual != expected:
            raise PermissionDecisionInvalid("permission decision does not bind to this exact request")
