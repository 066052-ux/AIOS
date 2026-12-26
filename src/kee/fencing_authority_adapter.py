"""Bridge the F7K coordinator callbacks to the lease authority contract.

This adapter is an in-process composition layer. The injected authority must
provide durable, linearizable operations; this adapter is not itself durable
and does not replace a production coordinator ledger.
"""
from __future__ import annotations

from kee.lease_evidence_journal import LeaseEvidenceJournalError, SQLiteLeaseEvidenceJournal

from kee.fencing_authority import (
    FencingAuthorityError,
    FencingAuthorityUnavailable,
    FencingScope,
    FencingTokenAuthority,
    LeaseGrant,
    LeaseRequest,
    validate_lease_grant,
    validate_lease_handoff,
    validate_lease_request,
    validate_lease_validation,
)


class FencingAuthorityAdapterError(FencingAuthorityError):
    """Reject a lease handoff that cannot safely authorize the target owner."""


class FencingAuthorityCoordinatorAdapter:
    """Adapt lease acquisition/currentness to the coordinator's token callbacks.

    The previous owner grant must be authenticated by the authority provider.
    The adapter revalidates it before each idempotent acquisition attempt,
    proves it terminal, acquires a strictly newer successor lease, and
    revalidates the successor. No fallback token is generated locally.
    """

    def __init__(
        self,
        *,
        authority: FencingTokenAuthority,
        previous_owner_lease: LeaseGrant,
        target_owner_id: str,
        source_region: str,
        target_region: str,
        fencing_domain: str,
        lease_ttl_seconds: int,
        evidence_journal: SQLiteLeaseEvidenceJournal | None = None,
    ) -> None:
        if not isinstance(authority, FencingTokenAuthority):
            raise FencingAuthorityAdapterError("a FencingTokenAuthority provider is required")
        validate_lease_grant(previous_owner_lease)
        for field, value in (
            ("target_owner_id", target_owner_id),
            ("source_region", source_region),
            ("target_region", target_region),
            ("fencing_domain", fencing_domain),
        ):
            if not isinstance(value, str) or not value.strip():
                raise FencingAuthorityAdapterError(f"{field} must be a non-empty string")
        if previous_owner_lease.owner_region != source_region:
            raise FencingAuthorityAdapterError("previous lease owner region does not match source region")
        if previous_owner_lease.owner_id == target_owner_id:
            raise FencingAuthorityAdapterError("target owner must differ from previous owner")
        if source_region == target_region:
            raise FencingAuthorityAdapterError("source and target regions must differ")
        if isinstance(lease_ttl_seconds, bool) or not isinstance(lease_ttl_seconds, int) or lease_ttl_seconds <= 0:
            raise FencingAuthorityAdapterError("lease_ttl_seconds must be a positive integer")
        if previous_owner_lease.scope.fencing_domain != fencing_domain:
            raise FencingAuthorityAdapterError("previous lease fencing domain does not match")
        self.authority = authority
        self.previous_owner_lease = previous_owner_lease
        self.target_owner_id = target_owner_id
        self.source_region = source_region
        self.target_region = target_region
        self.fencing_domain = fencing_domain
        self.lease_ttl_seconds = lease_ttl_seconds
        if evidence_journal is not None and not isinstance(evidence_journal, SQLiteLeaseEvidenceJournal):
            raise FencingAuthorityAdapterError("evidence_journal must be a SQLiteLeaseEvidenceJournal")
        self.evidence_journal = evidence_journal
        self._successor: LeaseGrant | None = None

    @property
    def successor_lease(self) -> LeaseGrant | None:
        return self._successor

    def issue_token(
        self, *, tenant_ref: str, stream_ref: str, drill_id: str,
        target_region: str,
    ) -> int:
        previous = self.previous_owner_lease
        if (tenant_ref != previous.scope.tenant_ref
            or stream_ref != previous.scope.stream_ref
            or target_region != self.target_region):
            raise FencingAuthorityAdapterError("coordinator request does not match the previous lease scope")

        if self.evidence_journal is not None:
            try:
                stored = self.evidence_journal.load_handoff(
                    scope=previous.scope, drill_id=drill_id
                )
            except LeaseEvidenceJournalError as exc:
                raise FencingAuthorityUnavailable("persisted lease handoff evidence is invalid") from exc
            if stored is not None:
                stored_previous, _, stored_successor, _ = stored
                if stored_previous != previous:
                    raise FencingAuthorityAdapterError("persisted handoff belongs to a different previous lease")
                try:
                    old_status = validate_lease_validation(
                        self.authority.validate_lease(previous), previous
                    )
                    new_status = validate_lease_validation(
                        self.authority.validate_lease(stored_successor), stored_successor
                    )
                except Exception as exc:
                    raise FencingAuthorityUnavailable("authority unavailable while recovering persisted handoff") from exc
                if old_status.is_current or old_status.reason_code not in {"expired", "revoked", "superseded"}:
                    raise FencingAuthorityAdapterError("persisted handoff no longer proves prior lease terminal")
                if not new_status.is_current:
                    raise FencingAuthorityAdapterError("persisted successor lease is no longer current")
                self._successor = stored_successor
                return stored_successor.fencing_token

        try:
            previous_status = self.authority.validate_lease(previous)
        except Exception as exc:
            raise FencingAuthorityUnavailable("previous owner lease status unavailable; handoff withheld") from exc
        try:
            previous_status = validate_lease_validation(previous_status, previous)
        except FencingAuthorityError as exc:
            raise FencingAuthorityAdapterError("previous owner lease status is not authoritative") from exc
        if previous_status.is_current:
            raise FencingAuthorityAdapterError("previous owner lease is still current")
        if previous_status.reason_code not in {"expired", "revoked", "superseded"}:
            raise FencingAuthorityAdapterError("previous owner lease is not proven terminal")

        request = LeaseRequest(
            scope=FencingScope(tenant_ref, stream_ref, self.fencing_domain),
            owner_id=self.target_owner_id,
            owner_region=self.target_region,
            drill_id=drill_id,
            idempotency_key="kee-m052-successor-lease:" + drill_id,
            ttl_seconds=self.lease_ttl_seconds,
        )
        validate_lease_request(request)
        try:
            successor = self.authority.acquire_lease(request)
        except Exception as exc:
            raise FencingAuthorityUnavailable("successor lease authority unavailable; failover withheld") from exc
        try:
            successor = validate_lease_grant(successor)
            validate_lease_handoff(previous, previous_status, successor)
            successor_status = validate_lease_validation(
                self.authority.validate_lease(successor), successor
            )
        except FencingAuthorityError as exc:
            raise FencingAuthorityAdapterError("successor lease failed handoff/currentness validation") from exc
        except Exception as exc:
            raise FencingAuthorityUnavailable("successor lease validation unavailable; failover withheld") from exc
        if not successor_status.is_current:
            raise FencingAuthorityAdapterError("successor lease is not current")
        if self.evidence_journal is not None:
            try:
                self.evidence_journal.record_handoff(
                    previous_grant=previous,
                    previous_validation=previous_status,
                    successor_grant=successor,
                    successor_validation=successor_status,
                )
            except Exception as exc:
                raise FencingAuthorityUnavailable(
                    "successor lease acquired but durable evidence persistence failed; token withheld"
                ) from exc
        self._successor = successor
        return successor.fencing_token

    def verify_token(
        self, *, tenant_ref: str, stream_ref: str, token: int,
        drill_id: str, target_region: str,
    ) -> bool:
        grant = self._successor
        if grant is None:
            return False
        if (tenant_ref != grant.scope.tenant_ref
            or stream_ref != grant.scope.stream_ref
            or token != grant.fencing_token
            or drill_id != grant.drill_id
            or target_region != grant.owner_region):
            return False
        try:
            status = validate_lease_validation(
                self.authority.validate_lease(grant), grant
            )
        except Exception as exc:
            raise FencingAuthorityUnavailable("successor lease currentness unavailable") from exc
        return status.is_current


__all__ = ["FencingAuthorityAdapterError", "FencingAuthorityCoordinatorAdapter"]
