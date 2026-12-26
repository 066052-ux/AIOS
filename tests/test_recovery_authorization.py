from copy import deepcopy
import pytest
from kee.recovery_authorization import RecoveryAuthorizationError, _canonical_digest, authorize_recovery, consume_recovery_authorization

NOW="2026-12-26T10:00:00+00:00"
EXP="2026-12-26T10:05:00+00:00"
REQ={"tenant_ref":"tenant-a","stream_ref":"stream-1","checkpoint_digest":"a"*64,
     "action":"restore_from_external_checkpoint","operator_id":"operator-1","state_digest":"b"*64}
ROLES=["security","data_owner"]

def approval(who, role, request=REQ, expiry=EXP):
    return {"approver_id":who,"role":role,"approved":True,"request_digest":_canonical_digest(request),
            "expires_at":expiry,"approval_ref":"approval-"+who,"signature":"proof"}

def issuer(payload):
    return {"ticket_id":"ticket-1","nonce":"nonce-1","payload":payload,"signature":"signed"}

def ticket(approvals=None, request=REQ, expires_at=EXP, issuer_fn=issuer):
    return authorize_recovery(request=request,approvals=approvals or [approval("sec","security"),approval("owner","data_owner")],
        required_roles=ROLES,quorum=2,now=NOW,expires_at=expires_at,
        verify_approval=lambda x:x.get("signature")=="proof",issue_ticket=issuer_fn)

class Nonces:
    def __init__(self, ok=True): self.ok,self.used=ok,set()
    def consume_once(self, *, ticket_id, nonce, expires_at):
        key=(ticket_id,nonce)
        if not self.ok or key in self.used: return False
        self.used.add(key); return True

class Audit:
    def __init__(self): self.events=[]
    def append(self,event): self.events.append(dict(event)); return "audit-1"

def consume(t, scope=REQ, state=None, now=NOW, nonce=None, audit=None):
    return consume_recovery_authorization(ticket=t,expected_scope=scope,
        current_state_digest=state or REQ["state_digest"],now=now,
        verify_ticket=lambda x:x.get("signature")=="signed",
        nonce_store=nonce or Nonces(),audit_writer=audit or Audit())

def test_valid_quorum_issues_bound_ticket():
    t=ticket(); assert t["payload"]["request_digest"]==_canonical_digest(REQ)
    assert t["payload"]["quorum"]==2

def test_self_approval_rejected():
    with pytest.raises(RecoveryAuthorizationError,match="own recovery"):
        ticket([approval("operator-1","security"),approval("owner","data_owner")])

def test_duplicate_approver_rejected():
    with pytest.raises(RecoveryAuthorizationError,match="duplicate approver"):
        ticket([approval("same","security"),approval("same","data_owner")])

def test_quorum_and_role_coverage_enforced():
    with pytest.raises(RecoveryAuthorizationError,match="quorum"):
        ticket([approval("sec","security")])
    with pytest.raises(RecoveryAuthorizationError,match="role coverage"):
        ticket([approval("s1","security"),approval("s2","security")])

def test_approval_must_be_approved_and_verified():
    bad=approval("sec","security"); bad["approved"]=False
    with pytest.raises(RecoveryAuthorizationError,match="not explicitly"):
        ticket([bad,approval("owner","data_owner")])
    with pytest.raises(RecoveryAuthorizationError,match="verification failed"):
        authorize_recovery(request=REQ,approvals=[approval("s","security"),approval("o","data_owner")],
            required_roles=ROLES,quorum=2,now=NOW,expires_at=EXP,verify_approval=lambda _:False,issue_ticket=issuer)

def test_exact_scope_and_expiry_bound_to_approval():
    changed=dict(REQ,action="quarantine_node")
    with pytest.raises(RecoveryAuthorizationError,match="scope does not match"):
        ticket([approval("s","security",changed),approval("o","data_owner")])
    with pytest.raises(RecoveryAuthorizationError,match="expiry does not match"):
        ticket([approval("s","security",expiry="2026-12-26T10:04:00+00:00"),approval("o","data_owner")])

def test_ticket_lifetime_is_future_and_at_most_15_minutes():
    with pytest.raises(RecoveryAuthorizationError,match="future"): ticket(expires_at=NOW)
    with pytest.raises(RecoveryAuthorizationError,match="15-minute"): ticket(expires_at="2026-12-26T10:20:00+00:00")

def test_action_allowlist():
    with pytest.raises(RecoveryAuthorizationError,match="not allowlisted"):
        ticket(request=dict(REQ,action="delete_database"))

def test_executor_gate_binds_scope_and_action():
    with pytest.raises(RecoveryAuthorizationError,match="scope/action"):
        consume(ticket(),scope=dict(REQ,action="quarantine_node"))

def test_state_drift_requires_new_approval():
    with pytest.raises(RecoveryAuthorizationError,match="state changed"):
        consume(ticket(),state="c"*64)

def test_expired_ticket_not_consumed():
    nonce=Nonces()
    with pytest.raises(RecoveryAuthorizationError,match="expired"):
        consume(ticket(),now="2026-12-26T10:05:00+00:00",nonce=nonce)
    assert not nonce.used

def test_bad_ticket_signature_rejected():
    t=ticket(); t["signature"]="tampered"
    with pytest.raises(RecoveryAuthorizationError,match="verification failed"): consume(t)

def test_nonce_one_time_and_replay_rejected():
    t=ticket(); nonce=Nonces(); result=consume(t,nonce=nonce)
    assert result["authorized"] is True and result["execution_performed"] is False
    with pytest.raises(RecoveryAuthorizationError,match="already consumed"): consume(t,nonce=nonce)

def test_nonce_provider_unavailable_fails_closed():
    with pytest.raises(RecoveryAuthorizationError,match="already consumed"): consume(ticket(),nonce=Nonces(False))

def test_audit_failure_blocks_nonce_consumption():
    class Broken:
        def append(self,event): raise RuntimeError("audit unavailable")
    nonce=Nonces()
    with pytest.raises(RuntimeError,match="audit unavailable"): consume(ticket(),nonce=nonce,audit=Broken())
    assert not nonce.used

def test_audit_precedes_nonce_consumption():
    order=[]
    class OrderedAudit:
        def append(self,event): order.append("audit"); return "audit-ref"
    class OrderedNonce(Nonces):
        def consume_once(self,**kwargs): order.append("nonce"); return super().consume_once(**kwargs)
    consume(ticket(),audit=OrderedAudit(),nonce=OrderedNonce())
    assert order==["audit","nonce"]

def test_issuer_must_bind_payload_nonce_and_signature():
    with pytest.raises(RecoveryAuthorizationError,match="exact authorization payload"):
        ticket(issuer_fn=lambda p:{"ticket_id":"t","nonce":"n","payload":{},"signature":"s"})
    with pytest.raises(RecoveryAuthorizationError,match="signature"):
        ticket(issuer_fn=lambda p:{"ticket_id":"t","nonce":"n","payload":p})

def test_ticket_protocol_and_digest_are_checked():
    t=ticket(); t["payload"]["protocol"]="wrong"
    with pytest.raises(RecoveryAuthorizationError,match="protocol"): consume(t)
    t=ticket(); t["payload"]["request_digest"]="0"*64
    with pytest.raises(RecoveryAuthorizationError,match="digest"): consume(t)

def test_timezone_required():
    with pytest.raises(RecoveryAuthorizationError,match="timezone"):
        ticket(expires_at="2026-12-26T10:05:00")
