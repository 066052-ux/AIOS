"""Immutable registry for transaction-bound KEE verifier callbacks.

The registry validates callback contracts and binds out-of-band trust inputs.
It does not implement cryptographic verification; each registered verifier
must call the appropriate domain-specific verification primitives.
"""
from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from datetime import datetime, timezone
import math
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any

from kee.unified_verifier_state import (
    STATE_DOMAINS,
    VerifierStateCandidate,
    VerifierValidationContext,
)


class VerifierRegistryError(ValueError):
    """Invalid verifier registry configuration or verification result."""


@dataclass(frozen=True, slots=True)
class VerifiedDomainState:
    """Immutable statement that a verifier accepted one exact candidate."""

    domain: str
    subject_id: str
    sequence: int
    scope: str
    object_sha256: str
    evidence_sha256: str
    verification_profile: str


DomainVerifier = Callable[
    [VerifierStateCandidate, VerifierValidationContext, Mapping[str, object], str],
    VerifiedDomainState,
]


def _freeze(value: Any, *, field: str) -> Any:
    """Recursively copy supported values into immutable containers."""
    if isinstance(value, float) and not math.isfinite(value):
        raise VerifierRegistryError(f"{field} contains a non-finite number")
    if value is None or isinstance(value, (str, bytes, bool, int, float)):
        return value
    if isinstance(value, Mapping):
        frozen: dict[str, object] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise VerifierRegistryError(f"{field} mapping keys must be strings")
            if key in frozen:
                raise VerifierRegistryError(f"{field} contains duplicate keys")
            frozen[key] = _freeze(item, field=field)
        return MappingProxyType(frozen)
    if isinstance(value, (list, tuple)):
        return tuple(_freeze(item, field=field) for item in value)
    if isinstance(value, (set, frozenset)):
        return frozenset(_freeze(item, field=field) for item in value)
    raise VerifierRegistryError(
        f"{field} contains unsupported mutable or opaque value: {type(value).__name__}"
    )


def _identifier(value: object, field: str) -> str:
    if (
        not isinstance(value, str)
        or not value.strip()
        or len(value) > 256
        or any(ord(char) < 32 or ord(char) == 127 for char in value)
    ):
        raise VerifierRegistryError(f"{field} must be a valid non-empty identifier")
    return value


@dataclass(frozen=True, slots=True)
class DomainVerifierSpec:
    """One domain's verifier, accepted profiles, dependencies and trust pins."""

    domain: str
    protocol_id: str
    accepted_profiles: tuple[str, ...]
    dependencies: frozenset[str]
    trust_inputs: Mapping[str, object]
    verifier: DomainVerifier

    def __post_init__(self) -> None:
        if self.domain not in STATE_DOMAINS:
            raise VerifierRegistryError("unknown verifier state domain")
        _identifier(self.protocol_id, "protocol_id")
        if (
            not isinstance(self.accepted_profiles, tuple)
            or not self.accepted_profiles
            or any(not isinstance(item, str) or not item.strip() for item in self.accepted_profiles)
            or len(set(self.accepted_profiles)) != len(self.accepted_profiles)
        ):
            raise VerifierRegistryError("accepted_profiles must be a non-empty unique tuple")
        if not isinstance(self.dependencies, frozenset):
            raise VerifierRegistryError("dependencies must be a frozenset")
        if self.domain in self.dependencies or not self.dependencies <= STATE_DOMAINS:
            raise VerifierRegistryError("dependencies contain self or unknown domains")
        if not isinstance(self.trust_inputs, Mapping):
            raise VerifierRegistryError("trust_inputs must be an out-of-band mapping")
        if not callable(self.verifier):
            raise VerifierRegistryError("verifier must be callable")
        object.__setattr__(
            self, "trust_inputs", _freeze(self.trust_inputs, field="trust_inputs")
        )


class DomainVerifierRegistry:
    """Require exactly one explicit verifier for each of the six state domains.

    Verifier callbacks must be pure: no persistence, network calls, global
    mutation or trust-affecting cache writes. The registry cannot prove purity;
    it makes trust inputs explicit and checks the returned candidate binding.
    """

    def __init__(self, specs: Sequence[DomainVerifierSpec]) -> None:
        if not isinstance(specs, Sequence) or isinstance(specs, (str, bytes)):
            raise VerifierRegistryError("specs must be a sequence")
        by_domain: dict[str, DomainVerifierSpec] = {}
        for spec in specs:
            if not isinstance(spec, DomainVerifierSpec):
                raise VerifierRegistryError("all registry entries must be DomainVerifierSpec")
            if spec.domain in by_domain:
                raise VerifierRegistryError(f"duplicate verifier for {spec.domain}")
            by_domain[spec.domain] = spec
        missing = STATE_DOMAINS - by_domain.keys()
        extra = by_domain.keys() - STATE_DOMAINS
        if missing or extra:
            raise VerifierRegistryError(
                f"registry must cover exactly six domains; missing={sorted(missing)}, "
                f"extra={sorted(extra)}"
            )
        self._specs = MappingProxyType(dict(by_domain))

    @property
    def specs(self) -> Mapping[str, DomainVerifierSpec]:
        return self._specs

    def _verify(
        self,
        spec: DomainVerifierSpec,
        candidate: VerifierStateCandidate,
        context: VerifierValidationContext,
        verification_time: str,
    ) -> None:
        if candidate.verification_profile not in spec.accepted_profiles:
            raise VerifierRegistryError(
                f"unsupported verification profile for {candidate.domain}"
            )
        available_domains = {domain for domain, _subject in context.heads}
        available_domains.update(item.domain for item in context.batch)
        missing_dependencies = spec.dependencies - available_domains
        if missing_dependencies:
            raise VerifierRegistryError(
                f"missing cross-domain state dependencies for {candidate.domain}: "
                f"{sorted(missing_dependencies)}"
            )
        result = spec.verifier(
            candidate, context, spec.trust_inputs, verification_time
        )
        if not isinstance(result, VerifiedDomainState):
            raise VerifierRegistryError(
                f"verifier for {candidate.domain} must return VerifiedDomainState"
            )
        expected = VerifiedDomainState(
            domain=candidate.domain,
            subject_id=candidate.subject_id,
            sequence=candidate.sequence,
            scope=candidate.scope,
            object_sha256=candidate.object_sha256,
            evidence_sha256=candidate.evidence_sha256,
            verification_profile=candidate.verification_profile,
        )
        if result != expected:
            raise VerifierRegistryError(
                f"verified result does not bind the exact {candidate.domain} candidate"
            )

    def callbacks(self, *, verification_time: str) -> Mapping[str, Callable]:
        """Adapt typed verifiers to UnifiedVerifierStateStore callback shape."""
        _identifier(verification_time, "verification_time")
        if not verification_time.endswith("Z"):
            raise VerifierRegistryError("verification_time must be an ISO-8601 UTC timestamp ending in Z")
        try:
            parsed_time = datetime.fromisoformat(verification_time[:-1] + "+00:00")
        except ValueError as exc:
            raise VerifierRegistryError("verification_time must be a valid ISO-8601 UTC timestamp") from exc
        if parsed_time.utcoffset() != timezone.utc.utcoffset(parsed_time):
            raise VerifierRegistryError("verification_time must use UTC")
        callbacks: dict[str, Callable] = {}
        for domain, spec in self._specs.items():
            def callback(
                candidate: VerifierStateCandidate,
                context: VerifierValidationContext,
                *,
                _spec: DomainVerifierSpec = spec,
            ) -> None:
                if candidate.domain != _spec.domain:
                    raise VerifierRegistryError("callback invoked for the wrong domain")
                self._verify(_spec, candidate, context, verification_time)

            callbacks[domain] = callback
        return MappingProxyType(callbacks)


__all__ = [
    "VerifierRegistryError",
    "VerifiedDomainState",
    "DomainVerifier",
    "DomainVerifierSpec",
    "DomainVerifierRegistry",
]
