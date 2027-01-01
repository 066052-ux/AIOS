"""Fail-closed tool registry, permission gateway, and result normalization (H003)."""
from __future__ import annotations

import hashlib
import copy
import json
import uuid
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone
from enum import Enum
from math import isfinite
from threading import RLock
from typing import Any, Mapping, Protocol

from .contracts import SideEffectClass, ToolCall, ToolOutcome, ToolResult
from .provider_reconciliation import (
    ProviderEvidenceTrust, ProviderLookupResult, ProviderOperationLookup, ProviderEvidenceVerifier, EvidenceVerificationResult, ProviderEvidenceReplayStore, SQLiteEvidenceReplayStore, ProviderVerifierTrustPolicy,
)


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


@dataclass(frozen=True)
class PreparedToolCall:
    """Safe handle and authoritative permission binding for a prepared call."""
    prepared_call_ref: str
    permission_request: PermissionRequest
    permission_decision: PermissionDecision
    requires_approval: bool
    tool_spec_digest: str
    idempotency_key_digest: str | None


@dataclass(frozen=True)
class _PreparedState:
    request: ToolRequest
    spec: ToolSpec
    adapter: ToolAdapter
    permission_request: PermissionRequest
    permission_decision: PermissionDecision


class ToolAdapter(Protocol):
    def invoke(self, call: ToolCall, *, timeout_seconds: float) -> AdapterResult: ...


class PermissionEvaluator(Protocol):
    def evaluate(self, request: PermissionRequest) -> PermissionDecision: ...


class ApprovalVerifier(Protocol):
    def verify(
        self, approval_ref: str, request: PermissionRequest,
        decision: PermissionDecision,
    ) -> bool: ...


class PreparedCallRestoreAuthorizer(Protocol):
    """Trust boundary that validates an authenticated durable recovery record."""

    def authorize_restore(
        self, recovery_record_id: str, request: ToolRequest,
        permission_request: PermissionRequest, decision: PermissionDecision, *,
        tool_spec_digest: str, idempotency_key_digest: str | None,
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


def _tool_spec_digest(spec: ToolSpec) -> str:
    payload = {
        "tool_name": spec.tool_name,
        "tool_version": spec.tool_version,
        "action": spec.action,
        "argument_schema": spec.argument_schema,
        "side_effect_class": spec.side_effect_class.value,
        "timeout_seconds": spec.timeout_seconds,
        "idempotency_supported": spec.idempotency_supported,
    }
    try:
        encoded = json.dumps(
            payload, sort_keys=True, separators=(",", ":"),
            ensure_ascii=False, allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ToolSchemaError("registered ToolSpec is not canonically serializable") from exc
    return hashlib.sha256(encoded).hexdigest()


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


class ToolGateway:
    """The only H003 path from a planned ToolRequest to a registered adapter."""

    def __init__(
        self,
        registry: ToolRegistry,
        permission_evaluator: PermissionEvaluator,
        *,
        approval_verifier: ApprovalVerifier | None = None,
        prepared_call_restore_authorizer: PreparedCallRestoreAuthorizer | None = None,
        evidence_verifier: ProviderEvidenceVerifier | None = None,
        evidence_replay_store: ProviderEvidenceReplayStore | None = None,
        expected_verifier_identity: str | None = None,
        verifier_trust_policy: ProviderVerifierTrustPolicy | None = None,
        evidence_max_age_seconds: float = 300.0,
        max_prepared_calls: int = 1024,
    ) -> None:
        if not isinstance(registry, ToolRegistry):
            raise ValueError("registry must be a ToolRegistry")
        if not callable(getattr(permission_evaluator, "evaluate", None)):
            raise ValueError("permission_evaluator must implement evaluate")
        if approval_verifier is not None and not callable(getattr(approval_verifier, "verify", None)):
            raise ValueError("approval_verifier must implement verify")
        if isinstance(max_prepared_calls, bool) or not isinstance(max_prepared_calls, int) or max_prepared_calls < 1:
            raise ValueError("max_prepared_calls must be a positive integer")
        self._max_prepared_calls = max_prepared_calls
        self._registry = registry
        self._permission_evaluator = permission_evaluator
        if prepared_call_restore_authorizer is not None and not callable(
            getattr(prepared_call_restore_authorizer, "authorize_restore", None)
        ):
            raise ValueError("prepared_call_restore_authorizer must implement authorize_restore")
        if evidence_verifier is not None and not callable(getattr(evidence_verifier, "verify", None)):
            raise ValueError("evidence_verifier must implement verify")
        if verifier_trust_policy is not None and not isinstance(verifier_trust_policy, ProviderVerifierTrustPolicy):
            raise ValueError("verifier_trust_policy must be a ProviderVerifierTrustPolicy")
        if verifier_trust_policy is not None:
            if expected_verifier_identity is not None and expected_verifier_identity != verifier_trust_policy.verifier_identity:
                raise ValueError("expected_verifier_identity conflicts with verifier_trust_policy")
            expected_verifier_identity = verifier_trust_policy.verifier_identity
        if evidence_verifier is not None and (not isinstance(expected_verifier_identity, str) or not expected_verifier_identity.strip()):
            raise ValueError("expected_verifier_identity is required with evidence_verifier")
        if verifier_trust_policy is not None and evidence_verifier is None:
            raise ValueError("verifier_trust_policy requires evidence_verifier")
        if (
            verifier_trust_policy is not None
            and verifier_trust_policy.require_durable_replay_store
            and evidence_replay_store is None
        ):
            raise ValueError("verifier_trust_policy requires a durable evidence replay store")
        if isinstance(evidence_max_age_seconds, bool) or not isinstance(evidence_max_age_seconds, (int, float)) or not isfinite(evidence_max_age_seconds) or evidence_max_age_seconds <= 0:
            raise ValueError("evidence_max_age_seconds must be finite and positive")
        if evidence_replay_store is not None and not callable(getattr(evidence_replay_store, "register_verified_evidence", None)):
            raise ValueError("evidence_replay_store must implement register_verified_evidence")
        self._evidence_verifier = evidence_verifier
        self._evidence_replay_store = evidence_replay_store
        self._expected_verifier_identity = expected_verifier_identity
        self._verifier_trust_policy = verifier_trust_policy
        self._allowed_evidence_trust_levels = (
            verifier_trust_policy.allowed_trust_levels
            if verifier_trust_policy is not None
            else frozenset({ProviderEvidenceTrust.EXTERNALLY_VERIFIED})
        )
        self._evidence_max_age = timedelta(seconds=evidence_max_age_seconds)
        self._verified_evidence_digests: set[str] = set()
        self._evidence_lock = RLock()
        self._approval_verifier = approval_verifier
        self._prepared_call_restore_authorizer = prepared_call_restore_authorizer
        self._prepared: dict[str, _PreparedState] = {}
        self._prepared_lock = RLock()

    def uses_approval_verifier(self, verifier: ApprovalVerifier) -> bool:
        """Return whether this gateway is wired to the exact approval service instance."""
        return self._approval_verifier is verifier

    def uses_prepared_call_restore_authorizer(
        self, authorizer: PreparedCallRestoreAuthorizer,
    ) -> bool:
        """Return whether this gateway is wired to the exact recovery authorizer instance."""
        return self._prepared_call_restore_authorizer is authorizer

    def prepare(self, request: ToolRequest) -> PreparedToolCall:
        """Validate and authorize once; never invoke an adapter in this phase."""
        if not isinstance(request, ToolRequest):
            raise ValueError("request must be a ToolRequest")
        spec, adapter = self._registry.resolve(
            request.tool_name, request.tool_version, request.action
        )
        # Canonical JSON round-trip snapshots nested arguments against caller mutation.
        try:
            arguments_snapshot = json.loads(json.dumps(
                request.arguments, sort_keys=True, separators=(",", ":"),
                ensure_ascii=False, allow_nan=False,
            ))
        except (TypeError, ValueError) as exc:
            raise ToolSchemaError(
                "tool arguments must be JSON-compatible values"
            ) from exc
        arguments_digest = _json_digest(arguments_snapshot)
        _validate_arguments(arguments_snapshot, spec.argument_schema)
        if (
            spec.side_effect_class is not SideEffectClass.NONE
            and spec.idempotency_supported
            and request.idempotency_key is None
        ):
            raise ToolSchemaError("this adapter supports idempotency and requires an idempotency_key")

        permission_request = PermissionRequest(
            task_id=request.task_id, plan_id=request.plan_id,
            plan_version=request.plan_version, step_id=request.step_id,
            actor_ref=request.actor_ref, scope=request.scope,
            tool_name=request.tool_name, tool_version=request.tool_version,
            action=request.action, resource_ref=request.resource_ref,
            side_effect_class=spec.side_effect_class,
            arguments_digest=arguments_digest,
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
            raise PermissionDecisionInvalid(
                "consequential side effects must require explicit approval"
            )

        snapshot = ToolRequest(
            task_id=request.task_id, plan_id=request.plan_id,
            plan_version=request.plan_version, step_id=request.step_id,
            actor_ref=request.actor_ref, scope=request.scope,
            tool_name=request.tool_name, tool_version=request.tool_version,
            action=request.action, arguments=arguments_snapshot,
            resource_ref=request.resource_ref, idempotency_key=request.idempotency_key,
            approval_ref=None,
        )
        prepared_ref = f"prepared:{uuid.uuid4().hex}"
        state = _PreparedState(snapshot, spec, adapter, permission_request, decision)
        with self._prepared_lock:
            if len(self._prepared) >= self._max_prepared_calls:
                raise GatewayError("prepared tool call capacity reached; execution blocked")
            self._prepared[prepared_ref] = state
        return PreparedToolCall(
            prepared_call_ref=prepared_ref,
            permission_request=permission_request,
            permission_decision=decision,
            requires_approval=decision.effect is PermissionEffect.REQUIRE_APPROVAL,
            tool_spec_digest=_tool_spec_digest(spec),
            idempotency_key_digest=(
                hashlib.sha256(request.idempotency_key.encode("utf-8")).hexdigest()
                if request.idempotency_key is not None else None
            ),
        )

    def restore_prepared(
        self, request: ToolRequest, decision: PermissionDecision, *,
        recovery_record_id: str,
    ) -> PreparedToolCall:
        """Rebuild an in-memory handle only after a trusted recovery authorizer approves.

        The permission evaluator is deliberately not re-run: the original decision
        is restored from authenticated durable metadata and must bind to the exact
        reconstructed request. This method never invokes an adapter.
        """
        if not isinstance(request, ToolRequest) or not isinstance(decision, PermissionDecision):
            raise ValueError("request and decision must be typed contracts")
        if not isinstance(recovery_record_id, str) or not recovery_record_id.strip():
            raise ValueError("recovery_record_id must be a non-empty string")
        if request.approval_ref is not None:
            raise PermissionDecisionInvalid("approval_ref must be restored from the authenticated recovery record, not caller input")
        authorizer = self._prepared_call_restore_authorizer
        if authorizer is None:
            raise PermissionUnavailable("durable prepared-call restoration is not configured")
        spec, adapter = self._registry.resolve(
            request.tool_name, request.tool_version, request.action
        )
        try:
            arguments_snapshot = json.loads(json.dumps(
                request.arguments, sort_keys=True, separators=(",", ":"),
                ensure_ascii=False, allow_nan=False,
            ))
        except (TypeError, ValueError) as exc:
            raise ToolSchemaError("tool arguments must be JSON-compatible values") from exc
        arguments_digest = _json_digest(arguments_snapshot)
        _validate_arguments(arguments_snapshot, spec.argument_schema)
        if spec.side_effect_class is SideEffectClass.NONE:
            raise PermissionDecisionInvalid("durable restoration is restricted to side-effecting calls")
        if (
            spec.idempotency_supported
            and request.idempotency_key is None
        ):
            raise ToolSchemaError("this adapter supports idempotency and requires an idempotency_key")
        permission_request = PermissionRequest(
            task_id=request.task_id, plan_id=request.plan_id,
            plan_version=request.plan_version, step_id=request.step_id,
            actor_ref=request.actor_ref, scope=request.scope,
            tool_name=request.tool_name, tool_version=request.tool_version,
            action=request.action, resource_ref=request.resource_ref,
            side_effect_class=spec.side_effect_class,
            arguments_digest=arguments_digest,
        )
        self._validate_decision(decision, permission_request)
        if decision.effect is not PermissionEffect.REQUIRE_APPROVAL:
            raise PermissionDecisionInvalid("restored side-effecting calls require the original REQUIRE_APPROVAL decision")
        spec_digest = _tool_spec_digest(spec)
        idempotency_digest = (
            hashlib.sha256(request.idempotency_key.encode("utf-8")).hexdigest()
            if request.idempotency_key is not None else None
        )
        try:
            authorized = authorizer.authorize_restore(
                recovery_record_id, request, permission_request, decision,
                tool_spec_digest=spec_digest,
                idempotency_key_digest=idempotency_digest,
            )
        except Exception as exc:
            raise PermissionUnavailable("durable recovery authorization unavailable; restore blocked") from exc
        if authorized is not True:
            raise PermissionDecisionInvalid("recovery record does not authorize this exact prepared call")
        snapshot = ToolRequest(
            task_id=request.task_id, plan_id=request.plan_id,
            plan_version=request.plan_version, step_id=request.step_id,
            actor_ref=request.actor_ref, scope=request.scope,
            tool_name=request.tool_name, tool_version=request.tool_version,
            action=request.action, arguments=arguments_snapshot,
            resource_ref=request.resource_ref, idempotency_key=request.idempotency_key,
            approval_ref=None,
        )
        prepared_ref = f"prepared:{uuid.uuid4().hex}"
        state = _PreparedState(snapshot, spec, adapter, permission_request, decision)
        with self._prepared_lock:
            if len(self._prepared) >= self._max_prepared_calls:
                raise GatewayError("prepared tool call capacity reached; restore blocked")
            self._prepared[prepared_ref] = state
        return PreparedToolCall(
            prepared_call_ref=prepared_ref, permission_request=permission_request,
            permission_decision=decision, requires_approval=True,
            tool_spec_digest=spec_digest,
            idempotency_key_digest=idempotency_digest,
        )

    def discard_prepared(self, prepared_call_ref: str) -> bool:
        """Destroy an unused in-memory prepared capability without adapter invocation."""
        if not isinstance(prepared_call_ref, str) or not prepared_call_ref.strip():
            raise ValueError("prepared_call_ref must be a non-empty string")
        with self._prepared_lock:
            return self._prepared.pop(prepared_call_ref, None) is not None

    def invoke_prepared(
        self, prepared_call_ref: str, *, approval_ref: str | None = None
    ) -> GatewayResult:
        """Execute the exact in-memory prepared snapshot, consuming its handle once."""
        if not isinstance(prepared_call_ref, str) or not prepared_call_ref.strip():
            raise ValueError("prepared_call_ref must be a non-empty string")
        with self._prepared_lock:
            state = self._prepared.get(prepared_call_ref)
            if state is None:
                raise ApprovalRequired("prepared call is unknown, expired, or already consumed")
            decision = state.permission_decision
            if decision.effect is PermissionEffect.REQUIRE_APPROVAL:
                if approval_ref is None or self._approval_verifier is None:
                    raise ApprovalRequired("an action-scoped approval is required")
                try:
                    approved = self._approval_verifier.verify(
                        approval_ref, state.permission_request, decision
                    )
                except Exception as exc:
                    raise ApprovalRequired(
                        "approval verification unavailable; tool call blocked"
                    ) from exc
                if approved is not True:
                    raise ApprovalRequired(
                        "approval is missing, expired, or does not match this action"
                    )
            elif approval_ref is not None:
                raise PermissionDecisionInvalid(
                    "approval_ref supplied for a call that does not require approval"
                )
            # Consume the prepared capability before adapter execution; never replay it.
            del self._prepared[prepared_call_ref]

        request = state.request
        call = ToolCall(
            call_id=uuid.uuid4().hex, task_id=request.task_id, step_id=request.step_id,
            tool_name=request.tool_name, tool_version=request.tool_version,
            action=request.action, arguments=copy.deepcopy(dict(request.arguments)),
            permission_decision_ref=decision.decision_ref,
            idempotency_key=request.idempotency_key,
            approval_ref=approval_ref if decision.effect is PermissionEffect.REQUIRE_APPROVAL else None,
        )
        return self._invoke_adapter(call, state.adapter, state.spec)

    def invoke(self, request: ToolRequest) -> GatewayResult:
        """Backward-compatible prepare-and-execute convenience path."""
        prepared = self.prepare(request)
        try:
            return self.invoke_prepared(
                prepared.prepared_call_ref, approval_ref=request.approval_ref
            )
        except GatewayError:
            with self._prepared_lock:
                self._prepared.pop(prepared.prepared_call_ref, None)
            raise

    @staticmethod
    def _invoke_adapter(call: ToolCall, adapter: ToolAdapter, spec: ToolSpec) -> GatewayResult:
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
                and adapter_result.outcome not in {ToolOutcome.UNKNOWN, ToolOutcome.PARTIAL}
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
            outcome = (
                ToolOutcome.UNKNOWN
                if spec.side_effect_class is not SideEffectClass.NONE
                else ToolOutcome.FAILED
            )
            normalized = ToolResult(
                call_id=call.call_id, outcome=outcome, started_at=started,
                completed_at=completed, retryable=False, error_code="TOOL_TIMEOUT",
            )
            return GatewayResult(call, normalized)
        except Exception as exc:
            completed = datetime.now(timezone.utc)
            outcome = (
                ToolOutcome.UNKNOWN
                if spec.side_effect_class is not SideEffectClass.NONE
                else ToolOutcome.FAILED
            )
            retryable = (
                isinstance(exc, AdapterFailure) and exc.retryable
                and spec.side_effect_class is SideEffectClass.NONE
            )
            error_code = exc.error_code if isinstance(exc, AdapterFailure) else "ADAPTER_ERROR"
            normalized = ToolResult(
                call_id=call.call_id, outcome=outcome, started_at=started,
                completed_at=completed, retryable=retryable, error_code=error_code,
            )
            return GatewayResult(call, normalized)

    def lookup_provider_operation(
        self, *, tool_name: str, tool_version: str, action: str,
        tool_spec_digest: str, provider_operation_ref: str,
    ) -> ProviderLookupResult:
        """Query provider state without restoring or invoking a tool capability."""
        if not isinstance(provider_operation_ref, str) or not provider_operation_ref.strip():
            raise ValueError("provider_operation_ref must be a non-empty opaque identifier")
        if not isinstance(tool_spec_digest, str) or not tool_spec_digest.strip():
            raise ValueError("tool_spec_digest must be a non-empty digest")
        spec, adapter = self._registry.resolve(tool_name, tool_version, action)
        if _tool_spec_digest(spec) != tool_spec_digest:
            raise PermissionDecisionInvalid("provider lookup ToolSpec fingerprint mismatch")
        lookup = getattr(adapter, "lookup_operation", None)
        if not callable(lookup):
            raise PermissionUnavailable("adapter does not support provider operation lookup")
        if not isinstance(adapter, ProviderOperationLookup):
            raise PermissionUnavailable("adapter does not implement the typed provider lookup contract")
        result = lookup(provider_operation_ref)
        if not isinstance(result, ProviderLookupResult):
            raise PermissionDecisionInvalid("adapter returned an invalid provider lookup result")
        # Provider adapters are not allowed to self-assign a higher trust tier.
        # The gateway stamps provenance and time, and labels the observation UNVERIFIED.
        gateway_observed_at = datetime.now(timezone.utc)
        # Preserve a provider-supplied observation timestamp when present; the
        # independent verifier must authenticate its binding and freshness.
        observed_at = result.observed_at or gateway_observed_at
        adapter_identity = f"{type(adapter).__module__}.{type(adapter).__qualname__}"
        evidence_payload = {
            "outcome": result.outcome.value,
            "provider_status_code": result.provider_status_code,
            "evidence_ref": result.evidence_ref,
            "adapter_identity": adapter_identity,
        }
        evidence_digest = hashlib.sha256(json.dumps(
            evidence_payload, sort_keys=True, separators=(",", ":"),
            ensure_ascii=False, allow_nan=False,
        ).encode("utf-8")).hexdigest()
        # Trust is assigned only by the separately configured verifier. Adapter
        # claims are discarded before the verifier sees the normalized observation.
        normalized = replace(
            result, adapter_identity=adapter_identity, observed_at=observed_at,
            evidence_digest=evidence_digest,
            evidence_trust=ProviderEvidenceTrust.UNVERIFIED,
            provider_operation_ref=provider_operation_ref,
        )
        trust = ProviderEvidenceTrust.UNVERIFIED
        if self._evidence_verifier is not None:
            if evidence_digest is None:
                raise PermissionDecisionInvalid("evidence digest is required for independent verification")
            with self._evidence_lock:
                if evidence_digest in self._verified_evidence_digests:
                    raise PermissionDecisionInvalid("duplicate provider evidence rejected")
            try:
                verification = self._evidence_verifier.verify(normalized)
            except Exception as exc:
                raise PermissionDecisionInvalid("independent evidence verification failed") from exc
            if not isinstance(verification, EvidenceVerificationResult):
                raise PermissionDecisionInvalid("evidence verifier returned an invalid result")
            if (
                verification.evidence_digest != normalized.evidence_digest
                or verification.provider_operation_ref != provider_operation_ref
                or verification.adapter_identity != normalized.adapter_identity
                or verification.observed_at != normalized.observed_at
            ):
                raise PermissionDecisionInvalid("evidence verification binding mismatch")
            now = datetime.now(timezone.utc)
            observed_age = now - normalized.observed_at.astimezone(timezone.utc)
            if observed_age < timedelta(seconds=-5) or observed_age > self._evidence_max_age:
                raise PermissionDecisionInvalid("provider observation is outside the allowed freshness window")
            verification_age = now - verification.verified_at.astimezone(timezone.utc)
            if verification_age < timedelta(seconds=-5) or verification_age > self._evidence_max_age:
                raise PermissionDecisionInvalid("evidence verification timestamp is outside the allowed freshness window")
            if verification.verifier_identity != self._expected_verifier_identity:
                raise PermissionDecisionInvalid("evidence verifier identity mismatch")
            if verification.trust not in self._allowed_evidence_trust_levels:
                raise PermissionDecisionInvalid("evidence trust level is not allowed by verifier policy")
            if self._evidence_replay_store is not None:
                try:
                    registered = self._evidence_replay_store.register_verified_evidence(
                        evidence_digest=evidence_digest,
                        provider_operation_ref=provider_operation_ref,
                        adapter_identity=normalized.adapter_identity,
                        verifier_identity=verification.verifier_identity,
                        observed_at=normalized.observed_at,
                        registered_at=now,
                    )
                except Exception as exc:
                    raise PermissionDecisionInvalid("durable evidence replay registration failed") from exc
                if not registered:
                    raise PermissionDecisionInvalid("duplicate provider evidence rejected")
            else:
                # Compatibility mode only: process-local protection does not
                # survive restart and must not be represented as durable.
                with self._evidence_lock:
                    if evidence_digest in self._verified_evidence_digests:
                        raise PermissionDecisionInvalid("duplicate provider evidence rejected")
                    self._verified_evidence_digests.add(evidence_digest)
            trust = verification.trust
        return replace(normalized, evidence_trust=trust)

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
