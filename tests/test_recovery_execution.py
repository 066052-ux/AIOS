import pytest
from kee.recovery_authorization import _canonical_digest, authorize_recovery
from kee.recovery_execution import RecoveryExecutionError, RecoveryOutcomeUnknown, execute_authorized_recovery
NOW="2026-12-26T10:00:00+00:00"; EXP="2026-12-26T10:05:00+00:00"
SCOPE={"tenant_ref":"t-1","stream_ref":"s-1","checkpoint_digest":"a"*64,
 "action":"restore_from_external_checkpoint","operator_id":"op-1","state_digest":"b"*64}
def make_ticket():
 approvals=[{"approver_id":who,"role":role,"approved":True,"request_digest":_canonical_digest(SCOPE),
  "expires_at":EXP,"signature":"approval-proof"} for who,role in [("sec","security"),("owner","data_owner")]]
 return authorize_recovery(request=SCOPE,approvals=approvals,required_roles=["security","data_owner"],
  quorum=2,now=NOW,expires_at=EXP,verify_approval=lambda _:True,
  issue_ticket=lambda p:{"ticket_id":"ticket-1","nonce":"nonce-1","payload":p,"signature":"ticket-proof"})
class Nonces:
 def __init__(self):self.used=set()
 def consume_once(self,*,ticket_id,nonce,expires_at):
  key=(ticket_id,nonce)
  if key in self.used:return False
  self.used.add(key);return True
class Audit:
 def __init__(self):self.events=[]
 def append(self,event):self.events.append(dict(event));return f"audit-{len(self.events)}"
class State:
 def __init__(self,values=None):self.values=list(values or ["b"*64,"c"*64])
 def read_state_digest(self,*,tenant_ref,stream_ref):return self.values.pop(0)
class Journal:
 def __init__(self,claim=True,record=True):self.claim=claim;self.record=record;self.outcomes=[]
 def claim_once(self,**kwargs):return self.claim
 def record_outcome(self,**kwargs):self.outcomes.append(kwargs);return self.record
def run(*,state=None,journal=None,audit=None,executor=None):
 return execute_authorized_recovery(ticket=make_ticket(),expected_scope=SCOPE,now=NOW,
  verify_ticket=lambda t:t.get("signature")=="ticket-proof",nonce_store=Nonces(),
  state_reader=state or State(),journal=journal or Journal(),audit_writer=audit or Audit(),
  executor=executor or (lambda **kw:{"status":"completed","pre_state_digest":"b"*64,
   "post_state_digest":"c"*64,"outcome_ref":"executor-result-1"}))
def test_authorized_execution_verifies_pre_and_post_state():
 r=run();assert r["status"]=="completed" and r["execution_performed"] is True
 assert r["pre_state_digest"]=="b"*64 and r["post_state_digest"]=="c"*64
def test_state_drift_before_authorization_blocks_execution():
 calls=[]
 with pytest.raises(RecoveryExecutionError,match="approved state"):
  run(state=State(["d"*64]),executor=lambda **kw:calls.append(kw))
 assert not calls
def test_scope_mismatch_blocks_execution():
 with pytest.raises(RecoveryExecutionError,match="scope"):
  execute_authorized_recovery(ticket=make_ticket(),expected_scope=dict(SCOPE,action="quarantine_node"),
   now=NOW,verify_ticket=lambda _:True,nonce_store=Nonces(),state_reader=State(),
   journal=Journal(),audit_writer=Audit(),executor=lambda **kw:None)
def test_journal_duplicate_claim_blocks_executor():
 calls=[]
 with pytest.raises(RecoveryExecutionError,match="already claimed"):
  run(journal=Journal(claim=False),executor=lambda **kw:calls.append(kw))
 assert not calls
def test_journal_provider_outage_blocks_executor():
 class Broken:
  def claim_once(self,**kw):raise RuntimeError("offline")
  def record_outcome(self,**kw):return True
 calls=[]
 with pytest.raises(RecoveryExecutionError,match="journal unavailable"):
  run(journal=Broken(),executor=lambda **kw:calls.append(kw))
 assert not calls
def test_start_audit_failure_blocks_executor():
 class Broken:
  def __init__(self):self.calls=0
  def append(self,event):
   self.calls+=1
   if self.calls==2:raise RuntimeError("offline")
   return f"audit-{self.calls}"
 calls=[];j=Journal()
 with pytest.raises(RecoveryExecutionError,match="start audit unavailable"):
  run(audit=Broken(),journal=j,executor=lambda **kw:calls.append(kw))
 assert not calls and j.outcomes[-1]["status"]=="not_started"
def test_executor_receives_stable_idempotency_key_and_scope():
 seen={}
 def executor(**kw):
  seen.update(kw);return {"status":"completed","pre_state_digest":"b"*64,
   "post_state_digest":"c"*64,"outcome_ref":"result"}
 r=run(executor=executor)
 assert seen["idempotency_key"]=="kee-m052-recovery:ticket-1"
 assert seen["tenant_ref"]=="t-1" and r["idempotency_key"]==seen["idempotency_key"]
def test_executor_exception_is_unknown_and_never_retried():
 calls=[];j=Journal()
 def executor(**kw):calls.append(kw);raise TimeoutError("lost response")
 with pytest.raises(RecoveryOutcomeUnknown,match="automatic retry"):run(journal=j,executor=executor)
 assert len(calls)==1 and j.outcomes[-1]["status"]=="unknown"
def test_executor_receipts_must_match_pre_and_post_state():
 with pytest.raises(RecoveryOutcomeUnknown,match="pre-state"):
  run(executor=lambda **kw:{"status":"completed","pre_state_digest":"x","post_state_digest":"c"*64,"outcome_ref":"r"})
 with pytest.raises(RecoveryOutcomeUnknown,match="post-state"):
  run(state=State(["b"*64,"d"*64]),executor=lambda **kw:{"status":"completed",
   "pre_state_digest":"b"*64,"post_state_digest":"c"*64,"outcome_ref":"r"})
def test_missing_outcome_reference_rejected():
 with pytest.raises(RecoveryOutcomeUnknown,match="outcome reference"):
  run(executor=lambda **kw:{"status":"completed","pre_state_digest":"b"*64,"post_state_digest":"c"*64})
def test_post_state_reader_outage_is_unknown():
 class Broken:
  def __init__(self):self.n=0
  def read_state_digest(self,**kw):
   self.n+=1
   if self.n==1:return "b"*64
   raise RuntimeError("offline")
 with pytest.raises(RecoveryOutcomeUnknown,match="independently verified"):run(state=Broken())
def test_final_audit_or_journal_failure_requires_reconciliation():
 class AuditFailSecond(Audit):
  def append(self,event):
   if len(self.events)==2:raise RuntimeError("audit down")
   return super().append(event)
 with pytest.raises(RecoveryOutcomeUnknown,match="final audit"):run(audit=AuditFailSecond())
 with pytest.raises(RecoveryOutcomeUnknown,match="final audit"):run(journal=Journal(record=False))
def test_audit_records_start_and_completion():
 a=Audit();run(audit=a)
 assert [x["event_type"] for x in a.events]==[
  "recovery_authorization_consumption","recovery_execution_started","recovery_execution_completed"]
