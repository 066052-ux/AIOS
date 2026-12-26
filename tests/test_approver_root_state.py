from __future__ import annotations
from concurrent.futures import ThreadPoolExecutor
import sqlite3
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest
from kee.approver_root_rotation import (
    APPROVER_ROOT_ROTATION_PROTOCOL, approver_root_digest, approver_root_signing_digest)
from kee.approver_root_state import ApproverRootStateStore, ApproverRootStateConflictError

def key(seed: bytes):
    private = Ed25519PrivateKey.from_private_bytes(seed * 32)
    public = private.public_key().public_bytes(encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw)
    return private, public

def keyset(prefix: str, seeds: tuple[bytes, bytes, bytes]):
    pairs = [key(seed) for seed in seeds]
    return ({f"{prefix}-{i}": pair[1] for i, pair in enumerate(pairs)},
            {f"{prefix}-{i}": pair[0] for i, pair in enumerate(pairs)})

def transition(old, new, sequence=1, previous=None):
    return {"protocol": APPROVER_ROOT_ROTATION_PROTOCOL,
        "policy_id": "prod-transparency-policy", "sequence": sequence,
        "previous_transition_sha256": previous, "issued_at": "2026-12-26T10:00:00Z",
        "expires_at": "2027-01-26T00:00:00Z", "old_root_sha256": approver_root_digest(old),
        "new_root_threshold": 2, "new_approvers": [
            {"approver_id": name, "public_key": public.hex()}
            for name, public in sorted(new.items())]}

def signatures(item, old_private, new_private):
    digest = approver_root_signing_digest(item)
    return ([{"role":"old","approver_id":name,"signature":old_private[name].sign(digest).hex()}
             for name in sorted(old_private)[:2]] +
            [{"role":"new","approver_id":name,"signature":new_private[name].sign(digest).hex()}
             for name in sorted(new_private)[:2]])

def accept(store, item, sigs, when="2026-12-26T11:00:00Z", initial=None):
    kwargs = {}
    if initial is not None:
        kwargs = {"initial_approver_keys":initial[0], "initial_root_threshold":2}
    return store.accept_transition(item, sigs,
        expected_policy_id="prod-transparency-policy", verification_time=when, **kwargs)

def test_initial_rotation_persists_and_reopens(tmp_path):
    old, oldpriv = keyset("old", (b"a",b"b",b"c"))
    new, newpriv = keyset("new", (b"x",b"y",b"z"))
    path=tmp_path/"roots.db"; store=ApproverRootStateStore(path)
    item=transition(old,new); verified=accept(store,item,signatures(item,oldpriv,newpriv),initial=(old,oldpriv))
    state=store.get(item["policy_id"])
    assert state.sequence==1 and state.root_sha256==approver_root_digest(new)
    assert state.root_threshold==2
    assert ApproverRootStateStore(path).get(item["policy_id"])==state
    assert len(store.history(item["policy_id"]))==1

def test_exact_retry_is_idempotent_and_same_sequence_fork_rejected(tmp_path):
    old, op=keyset("old",(b"a",b"b",b"c")); new,np=keyset("new",(b"x",b"y",b"z"))
    store=ApproverRootStateStore(tmp_path/"roots.db"); item=transition(old,new); sig=signatures(item,op,np)
    verified=accept(store,item,sig,initial=(old,op))
    assert accept(store,item,sig).transition_sha256==verified.transition_sha256
    fork=dict(item); fork["expires_at"]="2027-02-01T00:00:00Z"
    with pytest.raises(ApproverRootStateConflictError,match="equivocation"):
        accept(store,fork,signatures(fork,op,np))
    assert store.get(item["policy_id"]).transition_sha256==verified.transition_sha256
    assert len(store.history(item["policy_id"]))==1

def test_next_rotation_uses_stored_new_root_and_threshold(tmp_path):
    old,op=keyset("old",(b"a",b"b",b"c")); mid,mp=keyset("mid",(b"x",b"y",b"z"))
    new,np=keyset("new",(b"q",b"r",b"s"))
    store=ApproverRootStateStore(tmp_path/"roots.db")
    first=transition(old,mid); v1=accept(store,first,signatures(first,op,mp),initial=(old,op))
    second=transition(mid,new,2,v1.transition_sha256)
    v2=accept(store,second,signatures(second,mp,np))
    assert v2.sequence==2 and store.get(first["policy_id"]).root_sha256==approver_root_digest(new)
    assert len(store.history(first["policy_id"]))==2

def test_rollback_and_sequence_gap_do_not_advance_state(tmp_path):
    old,op=keyset("old",(b"a",b"b",b"c")); mid,mp=keyset("mid",(b"x",b"y",b"z"))
    new,np=keyset("new",(b"q",b"r",b"s"))
    store=ApproverRootStateStore(tmp_path/"roots.db")
    first=transition(old,mid); v1=accept(store,first,signatures(first,op,mp),initial=(old,op))
    second=transition(mid,new,2,v1.transition_sha256); v2=accept(store,second,signatures(second,mp,np))
    with pytest.raises(ApproverRootStateConflictError,match="rollback"):
        accept(store,first,signatures(first,op,mp))
    gap=transition(new,old,4,v2.transition_sha256)
    # The gap is rejected before the old/new key overlap check.
    with pytest.raises(ApproverRootStateConflictError,match="sequence"):
        accept(store,gap,signatures(gap,np,op))
    assert store.get(first["policy_id"]).sequence==2 and len(store.history(first["policy_id"]))==2

def test_invalid_signature_or_missing_bootstrap_root_does_not_write(tmp_path):
    old,op=keyset("old",(b"a",b"b",b"c")); new,np=keyset("new",(b"x",b"y",b"z"))
    store=ApproverRootStateStore(tmp_path/"roots.db"); item=transition(old,new); sig=signatures(item,op,np)
    sig[0]["signature"]="00"*64
    with pytest.raises(ApproverRootStateConflictError,match="verification failed"):
        accept(store,item,sig,initial=(old,op))
    assert store.get(item["policy_id"]) is None
    with pytest.raises(ValueError,match="initial pinned approver root"):
        accept(store,item,signatures(item,op,np))
    assert store.history(item["policy_id"])==()


def test_concurrent_conflicting_genesis_rotations_accept_exactly_one(tmp_path):
    old, op = keyset("old", (b"a", b"b", b"c"))
    new_a, np_a = keyset("new-a", (b"x", b"y", b"z"))
    new_b, np_b = keyset("new-b", (b"q", b"r", b"s"))
    store = ApproverRootStateStore(tmp_path / "concurrent.db")
    first = transition(old, new_a)
    second = transition(old, new_b)
    jobs = [
        (first, signatures(first, op, np_a)),
        (second, signatures(second, op, np_b)),
    ]
    def submit(item):
        transition_value, signature_value = item
        try:
            accept(store, transition_value, signature_value, initial=(old, op))
            return "accepted"
        except ApproverRootStateConflictError:
            return "conflict"
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(submit, jobs))
    assert sorted(results) == ["accepted", "conflict"]
    assert store.get(first["policy_id"]).sequence == 1
    assert len(store.history(first["policy_id"])) == 1


def test_corrupt_persisted_root_fails_closed(tmp_path):
    old, op = keyset("old", (b"a", b"b", b"c"))
    mid, mp = keyset("mid", (b"x", b"y", b"z"))
    new, np = keyset("new", (b"q", b"r", b"s"))
    path = tmp_path / "tamper.db"
    store = ApproverRootStateStore(path)
    first = transition(old, mid)
    v1 = accept(store, first, signatures(first, op, mp), initial=(old, op))
    second = transition(mid, new, 2, v1.transition_sha256)
    second_sigs = signatures(second, mp, np)
    with sqlite3.connect(path) as db:
        db.execute("UPDATE approver_root_heads SET root_json=? WHERE policy_id=?",
                   (b'{"attacker":"00"}', first["policy_id"]))
    with pytest.raises(ValueError, match="stored approver root is corrupt"):
        accept(store, second, second_sigs)
    assert store.get(first["policy_id"]).sequence == 1
    assert len(store.history(first["policy_id"])) == 1


def test_expired_rotation_does_not_advance_high_water(tmp_path):
    old,op=keyset("old",(b"a",b"b",b"c")); new,np=keyset("new",(b"x",b"y",b"z"))
    store=ApproverRootStateStore(tmp_path/"roots.db"); item=transition(old,new)
    with pytest.raises(ApproverRootStateConflictError,match="expired"):
        accept(store,item,signatures(item,op,np),when="2027-01-27T00:00:00Z",initial=(old,op))
    assert store.get(item["policy_id"]) is None
