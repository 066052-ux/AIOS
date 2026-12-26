from dataclasses import replace
import threading

import pytest

from kee.fencing_authority import (
    FencingAuthorityError, FencingScope, FencingTokenAuthority, LeaseGrant, LeaseRequest,
    LeaseRevocation, LeaseValidation, validate_lease_grant,
    validate_lease_handoff, validate_lease_request, validate_lease_validation,
    validate_revocation,
)


class FakeLinearizableAuthority:
    """Test-only, single-process authority model; not proof of distributed linearizability."""

    def __init__(self):
        self.now = 100
        self._lock = threading.RLock()
        self._states = {}
        self._acquire_keys = {}
        self._acquire_requests = {}
        self._renew_keys = {}
        self._renew_requests = {}
        self._revoke_keys = {}

    @staticmethod
    def _key(scope):
        return (scope.tenant_ref, scope.stream_ref, scope.fencing_domain)

    def acquire_lease(self, request):
        validate_lease_request(request)
        key = self._key(request.scope)
        idem = (key, request.idempotency_key)
        with self._lock:
            if idem in self._acquire_keys:
                if self._acquire_requests[idem] != request:
                    raise FencingAuthorityError("idempotency key reused with different request")
                return self._acquire_keys[idem]
            state = self._states.get(key, {
                "token": 0, "epoch": 0, "generation": 0,
                "grant": None, "revoked": False,
            })
            current = state["grant"]
            if current is not None and not state["revoked"] and self.now < current.expires_at_epoch:
                raise FencingAuthorityError("lease still active")
            token = state["token"] + 1
            epoch = state["epoch"] + 1
            generation = state["generation"] + 1
            grant = LeaseGrant(
                scope=request.scope, lease_id=f"lease-{token}",
                owner_id=request.owner_id, owner_region=request.owner_region,
                target_region=request.target_region, drill_id=request.drill_id,
                idempotency_key=request.idempotency_key, fencing_token=token,
                lease_epoch=epoch, owner_generation=generation, authority_term=1,
                issued_at_epoch=self.now, expires_at_epoch=self.now + request.ttl_seconds,
                proof=f"test-grant-proof-{token}",
            )
            state.update(token=token, epoch=epoch, generation=generation,
                         grant=grant, revoked=False)
            self._states[key] = state
            self._acquire_keys[idem] = grant
            self._acquire_requests[idem] = request
            return grant

    def renew_lease(self, grant, *, idempotency_key, ttl_seconds):
        validate_lease_grant(grant)
        if not isinstance(idempotency_key, str) or not idempotency_key:
            raise FencingAuthorityError("renew idempotency key required")
        if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int) or ttl_seconds <= 0:
            raise FencingAuthorityError("ttl_seconds must be positive")
        key = self._key(grant.scope)
        idem = (key, grant.lease_id, idempotency_key)
        with self._lock:
            if idem in self._renew_keys:
                if self._renew_requests[idem] != ttl_seconds:
                    raise FencingAuthorityError("renew idempotency key reused with different TTL")
                return self._renew_keys[idem]
            validation = self.validate_lease(grant)
            if not validation.is_current:
                raise FencingAuthorityError("cannot renew a non-current lease")
            renewed = replace(grant, expires_at_epoch=self.now + ttl_seconds,
                              proof=f"test-renew-proof-{grant.lease_id}-{idempotency_key}")
            self._states[key]["grant"] = renewed
            self._renew_keys[idem] = renewed
            self._renew_requests[idem] = ttl_seconds
            return renewed

    def validate_lease(self, grant):
        validate_lease_grant(grant)
        key = self._key(grant.scope)
        with self._lock:
            state = self._states.get(key)
            if state is None:
                return LeaseValidation(False, self.now, grant.fencing_token, None,
                    grant.lease_epoch, 1, "superseded", "test-validation-proof")
            current = state["grant"]
            if current is not None and current.lease_id == grant.lease_id and state["revoked"]:
                reason = "revoked"
            elif current is not None and current.lease_id == grant.lease_id and self.now >= current.expires_at_epoch:
                reason = "expired"
            elif current is not None and current.lease_id == grant.lease_id:
                reason = "current"
            else:
                reason = "superseded"
            is_current = reason == "current"
            return LeaseValidation(
                is_current=is_current, checked_at_epoch=self.now,
                current_fencing_token=state["token"],
                current_lease_id=current.lease_id if current else None,
                lease_epoch=state["epoch"], authority_term=1,
                reason_code=reason, proof=f"test-validation-proof-{reason}",
            )

    def revoke_lease(self, grant, *, idempotency_key):
        key = self._key(grant.scope)
        idem = (key, grant.lease_id, idempotency_key)
        with self._lock:
            if idem in self._revoke_keys:
                return self._revoke_keys[idem]
            state = self._states.get(key)
            revoked = bool(state and state["grant"] and
                           state["grant"].lease_id == grant.lease_id)
            if revoked:
                state["revoked"] = True
            result = LeaseRevocation(
                revoked=revoked, lease_id=grant.lease_id,
                fencing_token=grant.fencing_token, revoked_at_epoch=self.now,
                authority_term=1, proof=f"test-revocation-proof-{grant.lease_id}",
            )
            self._revoke_keys[idem] = result
            return result


def request(owner="primary", region="region-a", key="acquire-1", ttl=20, scope=None):
    return LeaseRequest(
        scope=scope or FencingScope("tenant-a", "stream-a", "database-writes"),
        owner_id=owner, owner_region=region,
        target_region="region-b" if region == "region-a" else "region-a",
        drill_id=f"drill-{key}", idempotency_key=key, ttl_seconds=ttl,
    )


def test_contract_is_implemented_by_reference_provider():
    authority = FakeLinearizableAuthority()
    assert isinstance(authority, FencingTokenAuthority)
    grant = authority.acquire_lease(request())
    assert isinstance(grant, LeaseGrant)
    assert validate_lease_grant(grant) == grant
    validation = authority.validate_lease(grant)
    assert validate_lease_validation(validation, grant).is_current


def test_acquire_is_idempotent_for_same_scope_and_idempotency_key():
    authority = FakeLinearizableAuthority()
    req = request()
    first = authority.acquire_lease(req)
    retry = authority.acquire_lease(req)
    assert retry == first
    assert retry.fencing_token == first.fencing_token


def test_active_lease_blocks_a_different_owner():
    authority = FakeLinearizableAuthority()
    authority.acquire_lease(request())
    with pytest.raises(FencingAuthorityError, match="lease still active"):
        authority.acquire_lease(request(owner="successor", region="region-b", key="acquire-2"))


def test_expired_lease_can_be_superseded_only_by_higher_token_and_epoch():
    authority = FakeLinearizableAuthority()
    previous = authority.acquire_lease(request(ttl=5))
    authority.now = 106
    assert authority.validate_lease(previous).reason_code == "expired"
    successor = authority.acquire_lease(request(owner="successor", region="region-b", key="acquire-2"))
    result = validate_lease_handoff(previous, authority.validate_lease(previous), successor)
    assert result.fencing_token == previous.fencing_token + 1
    assert result.lease_epoch == previous.lease_epoch + 1
    assert result.owner_generation == previous.owner_generation + 1


def test_current_previous_lease_cannot_be_handed_off():
    authority = FakeLinearizableAuthority()
    previous = authority.acquire_lease(request())
    successor = replace(previous, owner_id="successor", owner_region="region-b",
                        target_region="region-a", fencing_token=2,
                        lease_epoch=2, owner_generation=2)
    with pytest.raises(FencingAuthorityError, match="still current"):
        validate_lease_handoff(previous, authority.validate_lease(previous), successor)


def test_unknown_or_provider_outage_status_is_not_a_terminal_handoff():
    authority = FakeLinearizableAuthority()
    previous = authority.acquire_lease(request())
    unknown = replace(authority.validate_lease(previous), reason_code="unknown",
                      is_current=False)
    with pytest.raises(FencingAuthorityError, match="terminal state"):
        validate_lease_handoff(previous, unknown, previous)


def test_handoff_rejects_scope_replay_and_non_monotonic_successor():
    authority = FakeLinearizableAuthority()
    previous = authority.acquire_lease(request(ttl=1))
    authority.now = 102
    terminal = authority.validate_lease(previous)
    good = authority.acquire_lease(request(owner="successor", region="region-b", key="next"))
    with pytest.raises(FencingAuthorityError, match="scope"):
        validate_lease_handoff(previous, terminal,
            replace(good, scope=FencingScope("other-tenant", "stream-a", "database-writes")))
    with pytest.raises(FencingAuthorityError, match="strictly increase"):
        validate_lease_handoff(previous, terminal,
            replace(good, fencing_token=previous.fencing_token))


def test_renewal_preserves_token_epoch_and_is_idempotent():
    authority = FakeLinearizableAuthority()
    grant = authority.acquire_lease(request(ttl=5))
    renewed = authority.renew_lease(grant, idempotency_key="renew-1", ttl_seconds=30)
    retry = authority.renew_lease(grant, idempotency_key="renew-1", ttl_seconds=30)
    assert renewed == retry
    assert renewed.fencing_token == grant.fencing_token
    assert renewed.lease_epoch == grant.lease_epoch
    assert renewed.expires_at_epoch > grant.expires_at_epoch
    assert authority.validate_lease(renewed).is_current


def test_expired_lease_cannot_be_renewed():
    authority = FakeLinearizableAuthority()
    grant = authority.acquire_lease(request(ttl=2))
    authority.now = 103
    with pytest.raises(FencingAuthorityError, match="non-current"):
        authority.renew_lease(grant, idempotency_key="renew-late", ttl_seconds=30)


def test_revoke_is_exact_lease_bound_and_idempotent():
    authority = FakeLinearizableAuthority()
    grant = authority.acquire_lease(request())
    revoked = authority.revoke_lease(grant, idempotency_key="revoke-1")
    assert validate_revocation(revoked, grant).revoked
    assert authority.revoke_lease(grant, idempotency_key="revoke-1") == revoked
    assert authority.validate_lease(grant).reason_code == "revoked"


def test_scope_isolation_uses_independent_token_sequences():
    authority = FakeLinearizableAuthority()
    first = authority.acquire_lease(request())
    other_scope = FencingScope("tenant-b", "stream-a", "database-writes")
    second = authority.acquire_lease(request(scope=other_scope, key="other-scope"))
    assert first.fencing_token == second.fencing_token == 1


def test_concurrent_acquire_has_one_winner_per_active_scope():
    authority = FakeLinearizableAuthority()
    barrier = threading.Barrier(2)
    outcomes = []
    def acquire(owner, region, key):
        barrier.wait()
        try:
            outcomes.append(("ok", authority.acquire_lease(
                request(owner=owner, region=region, key=key))))
        except FencingAuthorityError:
            outcomes.append(("blocked", owner))
    threads = [
        threading.Thread(target=acquire, args=("owner-a", "region-a", "a")),
        threading.Thread(target=acquire, args=("owner-b", "region-b", "b")),
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert sum(kind == "ok" for kind, _ in outcomes) == 1
    assert sum(kind == "blocked" for kind, _ in outcomes) == 1


def test_acquire_idempotency_key_cannot_be_reused_for_different_request():
    authority = FakeLinearizableAuthority()
    authority.acquire_lease(request())
    with pytest.raises(FencingAuthorityError, match="different request"):
        authority.acquire_lease(request(owner="different-owner"))


def test_renew_idempotency_key_cannot_be_reused_for_different_ttl():
    authority = FakeLinearizableAuthority()
    grant = authority.acquire_lease(request())
    authority.renew_lease(grant, idempotency_key="renew-same", ttl_seconds=30)
    with pytest.raises(FencingAuthorityError, match="different TTL"):
        authority.renew_lease(grant, idempotency_key="renew-same", ttl_seconds=60)


def test_validation_rejects_authority_counter_rollback():
    authority = FakeLinearizableAuthority()
    authority.acquire_lease(request(ttl=1))
    authority.now = 102
    grant = authority.acquire_lease(
        request(owner="successor", region="region-b", key="successor", ttl=1)
    )
    authority.now = 104
    authority.acquire_lease(request(owner="third-owner", region="region-a", key="third"))
    valid = authority.validate_lease(grant)
    assert valid.current_fencing_token == 3
    with pytest.raises(FencingAuthorityError, match="rolled back"):
        validate_lease_validation(replace(valid, current_fencing_token=1), grant)


@pytest.mark.parametrize("bad", [0, -1, True, 1.5, "5", None])
def test_grant_rejects_invalid_monotonic_counters(bad):
    authority = FakeLinearizableAuthority()
    grant = authority.acquire_lease(request())
    with pytest.raises(FencingAuthorityError):
        validate_lease_grant(replace(grant, fencing_token=bad))


@pytest.mark.parametrize("ttl", [0, -1, True, 1.5, "10", None])
def test_request_rejects_invalid_lease_ttl(ttl):
    with pytest.raises(FencingAuthorityError):
        validate_lease_request(request(ttl=ttl))
