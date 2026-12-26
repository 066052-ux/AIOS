"""Read-only, fail-closed M052 recovery evidence verification.

This module coordinates existing cryptographic validators. It never restores,
rewrites, or advances high-water state. Production evidence providers and their
administrative trust boundaries remain deployment responsibilities.
"""
from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from typing import Any

from kee.anti_rollback import (
    AntiRollbackAuthenticationError,
    AntiRollbackError,
    classify_recovery,
    verify_manifest_entries,
    verify_signed_manifest,
)


class RecoveryEvidencePending(AntiRollbackError):
    """Required external evidence is unavailable or could not be verified."""


class RecoveryEvidenceRejected(AntiRollbackAuthenticationError):
    """Evidence is malformed, contradictory, or fails cryptographic validation."""


class RecoveryEvidenceVerifier:
    """Verify manifest, chain, publication, gossip, quorum and recovered state.

    Callbacks must perform real cryptographic and policy checks over the supplied
    raw evidence. Returning True is a trusted-provider assertion, not a substitute
    for independently reviewing and deploying those providers.
    """

    def __init__(
        self,
        *,
        trusted_authority_keys: Mapping[str, Mapping[str, bytes]],
        verify_manifest_chain: Callable[..., bool],
        verify_publication: Callable[..., bool],
        verify_gossip: Callable[..., bool],
        verify_quorum: Callable[..., bool],
    ) -> None:
        self.trusted_authority_keys = trusted_authority_keys
        self.verify_manifest_chain = verify_manifest_chain
        self.verify_publication = verify_publication
        self.verify_gossip = verify_gossip
        self.verify_quorum = verify_quorum
        for name, callback in (
            ("verify_manifest_chain", verify_manifest_chain),
            ("verify_publication", verify_publication),
            ("verify_gossip", verify_gossip),
            ("verify_quorum", verify_quorum),
        ):
            if not callable(callback):
                raise ValueError(f"{name} must be callable")

    @staticmethod
    def _require_true(callback: Callable[..., bool], *, stage: str, **kwargs: Any) -> None:
        try:
            result = callback(**kwargs)
        except Exception as exc:
            raise RecoveryEvidencePending(
                f"{stage} evidence provider unavailable; recovery is not authorized"
            ) from exc
        if result is not True:
            raise RecoveryEvidenceRejected(
                f"{stage} evidence verification failed"
            )

    def verify(
        self,
        *,
        signed_manifest: Mapping[str, object],
        external_entries: Sequence[Mapping[str, object]],
        recovered_entries: Sequence[Mapping[str, object]],
        manifest_chain: Sequence[Mapping[str, object]],
        publication_evidence: Mapping[str, object],
        gossip_evidence: Mapping[str, object],
        quorum_evidence: Mapping[str, Mapping[str, object]],
        verifier_high_water: Mapping[str, object] | None,
    ) -> dict[str, object]:
        """Return a recovery decision without mutating any persistent state."""
        if not isinstance(signed_manifest, Mapping):
            raise RecoveryEvidenceRejected("signed manifest must be an object")
        try:
            manifest = verify_signed_manifest(
                signed_manifest, trusted_keys=self.trusted_authority_keys
            )
        except Exception as exc:
            raise RecoveryEvidenceRejected("authority manifest signature invalid") from exc

        scope = manifest["scope"]
        if scope["complete"] is not True:
            raise RecoveryEvidenceRejected(
                "incomplete manifest scope cannot authorize recovery"
            )
        if not verify_manifest_entries(manifest, external_entries):
            raise RecoveryEvidenceRejected(
                "external entries do not match manifest scope, count or Merkle root"
            )

        expected_keys = {
            (str(item["tenant_ref"]), str(item["stream_ref"]))
            for item in external_entries
        }
        if not isinstance(quorum_evidence, Mapping):
            raise RecoveryEvidenceRejected("quorum_evidence must be a mapping")
        normalized_quorum: dict[tuple[str, str], object] = {}
        for tenant_ref, stream_map in quorum_evidence.items():
            if not isinstance(tenant_ref, str) or not isinstance(stream_map, Mapping):
                raise RecoveryEvidenceRejected(
                    "quorum evidence must be nested by tenant_ref and stream_ref"
                )
            for stream_ref, evidence in stream_map.items():
                if not isinstance(stream_ref, str):
                    raise RecoveryEvidenceRejected("quorum stream_ref must be a string")
                key = (tenant_ref, stream_ref)
                if key in normalized_quorum:
                    raise RecoveryEvidenceRejected("duplicate quorum evidence scope")
                normalized_quorum[key] = evidence
        if set(normalized_quorum) != expected_keys:
            raise RecoveryEvidenceRejected(
                "quorum evidence must cover every manifest stream exactly once"
            )
        for entry in external_entries:
            key = (str(entry["tenant_ref"]), str(entry["stream_ref"]))
            if entry.get("quorum_verified") is not True:
                raise RecoveryEvidenceRejected(
                    "manifest entry is not marked quorum verified"
                )
            if entry.get("unresolved_conflict_count") != 0:
                raise RecoveryEvidenceRejected(
                    "manifest entry contains unresolved conflicts"
                )
            self._require_true(
                self.verify_quorum,
                stage="witness quorum",
                entry=entry,
                evidence=normalized_quorum[key],
                manifest=manifest,
            )

        self._require_true(
            self.verify_manifest_chain,
            stage="manifest chain",
            signed_manifest=signed_manifest,
            chain=manifest_chain,
        )
        self._require_true(
            self.verify_publication,
            stage="external publication",
            signed_manifest=signed_manifest,
            evidence=publication_evidence,
        )
        self._require_true(
            self.verify_gossip,
            stage="witness gossip",
            manifest=manifest,
            entries=external_entries,
            evidence=gossip_evidence,
        )

        decision = classify_recovery(
            recovered_entries=recovered_entries,
            external_entries=external_entries,
            manifest_epoch=manifest["epoch"],
            verifier_high_water=verifier_high_water,
            manifest_sha256=signed_manifest["manifest_sha256"],
            manifest_chain_valid=True,
            inclusion_proof_valid=True,
            authority_available=True,
        )
        classification = decision["classification"]
        return {
            "protocol": "kee.anchor.recovery.decision.v1",
            "manifest_epoch": manifest["epoch"],
            "manifest_sha256": signed_manifest["manifest_sha256"],
            "classification": classification,
            "affected_streams": decision["affected_streams"],
            "safe_to_restore": classification == "recovery_consistent",
            "requires_operator_review": classification != "recovery_consistent",
            "persistent_state_mutated": False,
        }


__all__ = [
    "RecoveryEvidencePending",
    "RecoveryEvidenceRejected",
    "RecoveryEvidenceVerifier",
]
