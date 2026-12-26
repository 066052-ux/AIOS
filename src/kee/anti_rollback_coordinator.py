"""Fail-closed orchestration for M052 external anti-rollback publication.

Connects manifest/Merkle primitives to injected signing, append-only publication,
inclusion-evidence verification and verifier high-water services. Local SQLite
reference adapters do not meet the external-durability contract.
"""
from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from typing import Any

from kee.anchor_protocol import canonical_json
from kee.anti_rollback import (
    AntiRollbackAuthenticationError,
    AntiRollbackError,
    AuthoritySigner,
    AppendOnlyPublicationStore,
    VerifierHighWater,
    create_manifest,
    sign_manifest,
    verify_signed_manifest,
)


class AntiRollbackPublicationPending(AntiRollbackError):
    """External publication is incomplete; verifier high-water was not advanced."""


class AntiRollbackPublicationRejected(AntiRollbackError):
    """External publication evidence is invalid or conflicts with the manifest."""


class PublicationEvidenceVerifier:
    """Host-supplied verifier for external inclusion and retention evidence."""

    def verify(
        self,
        *,
        signed_manifest: Mapping[str, object],
        publication: Mapping[str, object],
    ) -> bool:
        """Verify the publication receipt, inclusion proof and retention status."""
        raise NotImplementedError


class AntiRollbackPublicationCoordinator:
    """Publish only quorum-clean snapshots with independently verified durability.

    Production implementations of publication_store and verifier_high_water must
    be independently administered and externally durable. A local SQLite
    reference result with durable=False is never accepted as protected success.
    """

    def __init__(
        self,
        *,
        signer: AuthoritySigner,
        publication_store: AppendOnlyPublicationStore,
        verifier_high_water: VerifierHighWater,
        trusted_authority_keys: Mapping[str, Mapping[str, bytes]],
        evidence_verifier: PublicationEvidenceVerifier | Callable[..., bool],
    ) -> None:
        if not isinstance(getattr(signer, "key_id", None), str) or not callable(
            getattr(signer, "sign_digest", None)
        ):
            raise ValueError("signer must expose key_id and sign_digest")
        if not callable(getattr(publication_store, "publish", None)):
            raise ValueError("publication_store must expose publish")
        if not callable(getattr(verifier_high_water, "get", None)) or not callable(
            getattr(verifier_high_water, "accept", None)
        ):
            raise ValueError("verifier_high_water must expose get and accept")
        if not isinstance(trusted_authority_keys, Mapping):
            raise ValueError("trusted_authority_keys must be a mapping")
        if not (
            callable(evidence_verifier)
            or callable(getattr(evidence_verifier, "verify", None))
        ):
            raise ValueError("evidence_verifier must be callable or expose verify")
        self.signer = signer
        self.publication_store = publication_store
        self.verifier_high_water = verifier_high_water
        self.trusted_authority_keys = trusted_authority_keys
        self.evidence_verifier = evidence_verifier

    def publish_snapshot(
        self,
        *,
        checkpoint_authority_id: str,
        epoch_policy_id: str,
        created_at: str,
        scope: Mapping[str, object],
        entries: Sequence[Mapping[str, object]],
        witness_membership_digest: str,
        verifier_set_digest: str,
        software_protocol_versions: Mapping[str, str],
    ) -> dict[str, object]:
        """Publish the next manifest and advance high-water only after proof."""
        if not isinstance(entries, Sequence) or isinstance(entries, (str, bytes)):
            raise AntiRollbackError("entries must be a sequence")
        for entry in entries:
            if not isinstance(entry, Mapping):
                raise AntiRollbackError("snapshot entries must be mappings")
            if entry.get("quorum_verified") is not True:
                raise AntiRollbackAuthenticationError(
                    "every snapshot entry must have a verified witness quorum"
                )
            if entry.get("unresolved_conflict_count") != 0:
                raise AntiRollbackAuthenticationError(
                    "snapshot contains unresolved witness or gossip conflicts"
                )

        current = self.verifier_high_water.get()
        if current is None:
            epoch, previous_digest = 1, None
        else:
            current_epoch = current.get("epoch")
            previous_digest = current.get("manifest_sha256")
            if (
                isinstance(current_epoch, bool)
                or not isinstance(current_epoch, int)
                or current_epoch < 1
                or not isinstance(previous_digest, str)
                or len(previous_digest) != 64
                or any(c not in "0123456789abcdef" for c in previous_digest)
            ):
                raise AntiRollbackAuthenticationError(
                    "verifier high-water state is malformed"
                )
            epoch = current_epoch + 1

        manifest = create_manifest(
            checkpoint_authority_id=checkpoint_authority_id,
            authority_key_id=self.signer.key_id,
            epoch=epoch,
            previous_manifest_sha256=previous_digest,
            created_at=created_at,
            policy_id=epoch_policy_id,
            scope=scope,
            entries=entries,
            witness_membership_digest=witness_membership_digest,
            verifier_set_digest=verifier_set_digest,
            software_protocol_versions=software_protocol_versions,
        )
        signed = sign_manifest(manifest, self.signer)
        verify_signed_manifest(signed, trusted_keys=self.trusted_authority_keys)
        digest = str(signed["manifest_sha256"])
        payload = canonical_json(signed)
        idempotency_key = f"m052-arca:{epoch}:{digest}"

        try:
            publication = self.publication_store.publish(
                manifest_sha256=digest,
                epoch=epoch,
                payload=payload,
                idempotency_key=idempotency_key,
            )
        except Exception as exc:
            raise AntiRollbackPublicationPending(
                "external publication provider failed; verifier high-water unchanged"
            ) from exc
        if not isinstance(publication, Mapping):
            raise AntiRollbackPublicationRejected(
                "publication provider returned a non-object response"
            )
        if (
            publication.get("epoch") != epoch
            or publication.get("manifest_sha256") != digest
            or publication.get("status") not in {"stored", "already_published"}
        ):
            raise AntiRollbackPublicationRejected(
                "publication response does not bind the requested manifest"
            )
        if publication.get("durable") is not True:
            raise AntiRollbackPublicationPending(
                "external durability is not confirmed; verifier high-water unchanged"
            )
        if publication.get("retention_confirmed") is not True:
            raise AntiRollbackPublicationPending(
                "retention is not confirmed; verifier high-water unchanged"
            )
        proof_digest = publication.get("publication_receipt_sha256")
        log_position = publication.get("log_position")
        if (
            not isinstance(proof_digest, str)
            or len(proof_digest) != 64
            or any(c not in "0123456789abcdef" for c in proof_digest)
            or not isinstance(log_position, str)
            or not log_position.strip()
        ):
            raise AntiRollbackPublicationRejected(
                "publication receipt or external log position is malformed"
            )
        try:
            if callable(self.evidence_verifier):
                proof_valid = self.evidence_verifier(
                    signed_manifest=signed, publication=publication
                )
            else:
                proof_valid = self.evidence_verifier.verify(
                    signed_manifest=signed, publication=publication
                )
        except Exception as exc:
            raise AntiRollbackPublicationPending(
                "publication evidence verification is unavailable; high-water unchanged"
            ) from exc
        if proof_valid is not True:
            raise AntiRollbackPublicationRejected(
                "external inclusion or retention evidence verification failed"
            )

        try:
            high_water_status = self.verifier_high_water.accept(
                epoch=epoch,
                manifest_sha256=digest,
                previous_manifest_sha256=previous_digest,
            )
        except Exception as exc:
            raise AntiRollbackPublicationPending(
                "publication is durable but verifier high-water update failed; retry exact manifest"
            ) from exc
        if high_water_status not in {"accepted", "already_accepted"}:
            raise AntiRollbackPublicationRejected(
                "verifier high-water provider returned an unknown status"
            )
        return {
            "status": "externally_checkpointed",
            "epoch": epoch,
            "manifest_sha256": digest,
            "publication_receipt_sha256": proof_digest,
            "log_position": log_position,
            "high_water_status": high_water_status,
            "idempotency_key": idempotency_key,
            "durability_verified": True,
        }


__all__ = [
    "AntiRollbackPublicationPending",
    "AntiRollbackPublicationRejected",
    "PublicationEvidenceVerifier",
    "AntiRollbackPublicationCoordinator",
]
