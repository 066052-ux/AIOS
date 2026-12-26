import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from kee.anti_rollback import create_manifest, sign_manifest
from kee.recovery_integrity import (
    RecoveryIntegrityError, RecoveryIntegrityPending,
    RecoveryIntegrityVerifier, transition_drill_state,
)

def fixture():
    entry={
      "tenant_ref":"tenant-a","stream_ref":"stream-a",
      "anchor_sequence":5,"witness_sequence":5,
      "checkpoint_sha256":"1"*64,"anchor_receipt_sha256":"2"*64,
      "witness_record_sha256":"3"*64,"peer_head_sequence":5,
      "peer_head_sha256":"4"*64,"quorum_verified":True,
      "unresolved_conflict_count":0,"conflict_set_sha256":None,
      "observation_generation":2,"observation_ledger_sha256":"5"*64,
      "last_reconciliation_epoch":1,
    }
    scope={"scope_id":"scope-a","complete":True,
      "tenant_streams":[{"tenant_ref":"tenant-a","stream_ref":"stream-a"}]}
    private=Ed25519PrivateKey.generate()
    public=private.public_key().public_bytes(
      encoding=serialization.Encoding.Raw,format=serialization.PublicFormat.Raw)
    class Signer:
      key_id="authority-key"
      def sign_digest(self,digest):return private.sign(digest)
    manifest=create_manifest(checkpoint_authority_id="authority-a",
      authority_key_id="authority-key",epoch=1,previous_manifest_sha256=None,
      created_at="2026-12-26T00:00:00Z",policy_id="policy-a",scope=scope,
      entries=[entry],witness_membership_digest="6"*64,
      verifier_set_digest="7"*64,software_protocol_versions={"kee":"0.40.0"})
    signed=sign_manifest(manifest,Signer())
    return entry,manifest,signed,{ "authority-a":{"authority-key":public} }

DATA=fixture()

def verifier(replica=lambda **kw:True,shard=lambda **kw:True,audit=lambda **kw:True):
    _,_,_,keys=DATA
    return RecoveryIntegrityVerifier(trusted_authority_keys=keys,
      verify_replica=replica,verify_shard=shard,verify_audit_chain=audit)

def kwargs():
    entry,manifest,signed,_=DATA
    root=manifest["entries_root_sha256"]
    replica={"replica_id":"r1","manifest_sha256":signed["manifest_sha256"],
      "entries_root_sha256":root,"observed_epoch":1}
    shard={"shard_id":"shard-1","present":True,"sha256":"8"*64}
    return dict(signed_manifest=signed,external_entries=[entry],recovered_entries=[entry],
      required_replica_ids=["r1"],replica_evidence=[replica],
      expected_shard_ids=["shard-1"],shard_evidence=[shard],
      audit_evidence={"chain":"proof"},
      recovery_receipt={"status":"completed","checkpoint_manifest_sha256":signed["manifest_sha256"],"post_state_digest":"9"*64},
      rto_seconds=30,rpo_seconds=5,rto_target_seconds=60,rpo_target_seconds=10,
      minimum_replica_quorum=1)

def test_full_integrity_and_slo_verification():
    result=verifier().verify(**kwargs())
    assert result["integrity_status"]=="verified"
    assert result["drill_status"]=="completed"
    assert result["operational_slo_status"]=="met"
    assert result["persistent_state_mutated"] is False

def test_recovered_merkle_root_mismatch_rejected():
    data=kwargs();data["recovered_entries"]=[]
    with pytest.raises(RecoveryIntegrityError,match="recovered entries"):
        verifier().verify(**data)

def test_replica_digest_mismatch_rejected():
    data=kwargs();data["replica_evidence"][0]["manifest_sha256"]="f"*64
    with pytest.raises(RecoveryIntegrityError,match="replica manifest"):
        verifier().verify(**data)

def test_replica_quorum_requires_all_configured_evidence_and_threshold():
    data=kwargs();data["required_replica_ids"]=["r1","r2"];data["minimum_replica_quorum"]=2
    with pytest.raises(RecoveryIntegrityError,match="replica quorum"):
        verifier().verify(**data)


def test_replica_quorum_can_complete_with_one_missing_member():
    data=kwargs();data["required_replica_ids"]=["r1","r2"]
    result=verifier().verify(**data)
    assert result["replicas_verified"]==["r1"]
    assert result["replicas_missing"]==["r2"]
    assert result["replica_quorum"]==1

def test_replica_provider_failure_is_pending():
    with pytest.raises(RecoveryIntegrityPending,match="provider unavailable"):
        verifier(replica=lambda **kw:(_ for _ in ()).throw(TimeoutError())).verify(**kwargs())


def test_stale_replica_epoch_rejected():
    data=kwargs();data["replica_evidence"][0]["observed_epoch"]=0
    with pytest.raises(RecoveryIntegrityError,match="stale replica"):
        verifier().verify(**data)

def test_split_brain_replica_provider_rejection_fails_closed():
    with pytest.raises(RecoveryIntegrityError,match="replica evidence verification failed"):
        verifier(replica=lambda **kw:False).verify(**kwargs())

def test_missing_shard_rejected():
    data=kwargs();data["shard_evidence"][0]["present"]=False
    with pytest.raises(RecoveryIntegrityError,match="shard missing"):
        verifier().verify(**data)

def test_shard_inventory_gap_rejected():
    data=kwargs();data["shard_evidence"]=[]
    with pytest.raises(RecoveryIntegrityError,match="exactly cover"):
        verifier().verify(**data)

def test_audit_gap_rejected():
    with pytest.raises(RecoveryIntegrityError,match="audit chain evidence verification failed"):
        verifier(audit=lambda **kw:False).verify(**kwargs())

def test_audit_provider_outage_is_pending():
    with pytest.raises(RecoveryIntegrityPending,match="provider unavailable"):
        verifier(audit=lambda **kw:(_ for _ in ()).throw(TimeoutError())).verify(**kwargs())

def test_rto_rpo_breach_is_separated_from_integrity_failure():
    data=kwargs();data["rto_seconds"]=120;data["rpo_seconds"]=20
    result=verifier().verify(**data)
    assert result["integrity_status"]=="verified"
    assert result["operational_slo_status"]=="breached"
    assert result["rto_breached"] and result["rpo_breached"]
    assert result["requires_operator_review"]

def test_non_finite_or_negative_metrics_rejected():
    data=kwargs();data["rto_seconds"]=float("nan")
    with pytest.raises(RecoveryIntegrityError,match="finite non-negative"):
        verifier().verify(**data)
    data=kwargs();data["rpo_seconds"]=-1
    with pytest.raises(RecoveryIntegrityError,match="finite non-negative"):
        verifier().verify(**data)

def test_receipt_must_bind_verified_checkpoint():
    data=kwargs();data["recovery_receipt"]["checkpoint_manifest_sha256"]="e"*64
    with pytest.raises(RecoveryIntegrityError,match="not bound"):
        verifier().verify(**data)

def test_drill_state_machine_happy_path():
    state=transition_drill_state("prepared","start")
    state=transition_drill_state(state,"begin_verification")
    assert transition_drill_state(state,"verification_passed")=="completed"

def test_unknown_state_requires_operator_and_cannot_auto_complete():
    with pytest.raises(RecoveryIntegrityError,match="operator approval"):
        transition_drill_state("unknown","operator_reconcile")
    assert transition_drill_state("unknown","operator_reconcile",operator_approved=True)=="verifying"
    with pytest.raises(RecoveryIntegrityError,match="illegal"):
        transition_drill_state("unknown","verification_passed",operator_approved=True)

def test_integrity_conflict_quarantines_and_is_terminal():
    state=transition_drill_state("verifying","integrity_conflict")
    assert state=="quarantined"
    with pytest.raises(RecoveryIntegrityError,match="illegal"):
        transition_drill_state(state,"start")
