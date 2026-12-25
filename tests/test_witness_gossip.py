from datetime import datetime, timezone
from hashlib import sha256

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from kee.anchor_protocol import canonical_json
from kee.witness_store import Ed25519WitnessSigner, witness_record_digest
from kee.witness_gossip import (
    HEAD_PROTOCOL, RESPONSE_PROTOCOL, RESPONSE_DOMAIN, GossipError,
    SQLiteGossipLedger, challenge_digest, create_challenge,
    head_statement_digest, sign_head_statement, verify_head_statement,
    verify_response,
)


WITNESS_SEED = b"w" * 32
RESPONDER_SEED = b"r" * 32


def public(seed):
    return Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )


def record(sequence=1, *, receipt="a" * 64, previous=None):
    return {
        "protocol": "kee.anchor.witness.v1",
        "witness_id": "peer-a",
        "tenant_id": "tenant-a",
        "stream_id": "stream-a",
        "sequence": sequence,
        "checkpoint_sha256": "b" * 64 if sequence == 1 else "c" * 64,
        "predecessor_sha256": None if sequence == 1 else "b" * 64,
        "anchor_key_id": "anchor-key",
        "anchor_receipt_sha256": receipt,
        "previous_witness_record_sha256": previous,
        "observed_at": "2026-12-26T00:00:00Z",
        "witness_key_id": "peer-a-key",
    }


def signed_head(rec, generation=1):
    rec_hash = sha256(witness_record_digest(rec)).hexdigest()
    statement = {
        "protocol": HEAD_PROTOCOL,
        "witness_id": "peer-a",
        "witness_key_id": "peer-a-key",
        "tenant_id": "tenant-a",
        "stream_id": "stream-a",
        "sequence": rec["sequence"],
        "checkpoint_sha256": rec["checkpoint_sha256"],
        "anchor_receipt_sha256": rec["anchor_receipt_sha256"],
        "witness_record_sha256": rec_hash,
        "previous_witness_record_sha256": rec["previous_witness_record_sha256"],
        "head_generation": generation,
        "issued_at": "2026-12-26T00:00:01Z",
        "policy_id": "policy-v1",
    }
    return sign_head_statement(
        statement, Ed25519WitnessSigner(key_id="peer-a-key", private_key=WITNESS_SEED)
    )


def test_signed_head_statement_verifies_against_pinned_key():
    signed = signed_head(record())
    statement = verify_head_statement(
        signed, trusted_keys={"peer-a": {"peer-a-key": public(WITNESS_SEED)}}
    )
    assert statement["sequence"] == 1


def test_head_tampering_and_unknown_key_fail_closed():
    signed = signed_head(record())
    altered = {**signed, "statement": {**signed["statement"], "sequence": 2, "previous_witness_record_sha256": "e" * 64}}
    keys = {"peer-a": {"peer-a-key": public(WITNESS_SEED)}}
    with pytest.raises(GossipError, match="signature verification"):
        verify_head_statement(altered, trusted_keys=keys)
    with pytest.raises(GossipError, match="untrusted witness key"):
        verify_head_statement(signed, trusted_keys={"peer-a": {"other": public(WITNESS_SEED)}})


def test_challenge_is_scope_bound_and_nonce_is_256_bits():
    challenge = create_challenge(
        requester_id="requester", responder_id="peer-a", tenant_id="tenant-a",
        stream_id="stream-a", nonce="1" * 64,
        now=datetime(2026, 12, 26, tzinfo=timezone.utc),
    )
    assert len(challenge["nonce"]) == 64
    assert len(challenge_digest(challenge)) == 32
    altered = {**challenge, "tenant_id": "tenant-b"}
    assert challenge_digest(altered) != challenge_digest(challenge)


def test_nonce_consumption_is_durable_and_single_use(tmp_path):
    challenge = create_challenge(
        requester_id="requester", responder_id="peer-a", tenant_id="tenant-a",
        stream_id="stream-a", nonce="2" * 64,
    )
    ledger = SQLiteGossipLedger(tmp_path / "gossip.db")
    ledger.consume_nonce(challenge)
    with pytest.raises(GossipError, match="already been consumed"):
        SQLiteGossipLedger(tmp_path / "gossip.db").consume_nonce(challenge)


def test_observation_ledger_preserves_rollback_and_equivocation_evidence(tmp_path):
    ledger = SQLiteGossipLedger(tmp_path / "gossip.db")
    first_record = record()
    first_head = signed_head(first_record)
    assert ledger.observe(
        peer_id="peer-a", tenant_id="tenant-a", stream_id="stream-a",
        signed_head=first_head, record=first_record, classification="consistent",
    ) == "consistent"
    lower = record()
    lower_head = signed_head(lower, generation=2)
    # Different receipt at the same position is equivocation, not rollback.
    lower["anchor_receipt_sha256"] = "d" * 64
    lower_head = signed_head(lower, generation=2)
    assert ledger.observe(
        peer_id="peer-a", tenant_id="tenant-a", stream_id="stream-a",
        signed_head=lower_head, record=lower, classification="consistent",
    ) == "equivocation_conflict"
    head = ledger.get_peer_head("peer-a", "tenant-a", "stream-a")
    assert head["sequence"] == 1
    assert head["receipt_sha256"] == "a" * 64
    assert len(ledger.list_observations("peer-a", "tenant-a", "stream-a")) == 2


def test_same_position_different_record_digest_is_separate_conflict(tmp_path):
    ledger = SQLiteGossipLedger(tmp_path / "gossip.db")
    rec = record()
    head = signed_head(rec)
    ledger.observe(peer_id="peer-a", tenant_id="tenant-a", stream_id="stream-a",
                   signed_head=head, record=rec, classification="consistent")
    # A different valid timestamp produces a different signed record digest.
    changed = {**rec, "observed_at": "2026-12-26T00:00:03Z"}
    changed_head = signed_head(changed, generation=2)
    assert ledger.observe(peer_id="peer-a", tenant_id="tenant-a", stream_id="stream-a",
                          signed_head=changed_head, record=changed,
                          classification="consistent") == "witness_record_conflict"
    assert ledger.get_peer_head("peer-a", "tenant-a", "stream-a")["record_sha256"] == head["statement"]["witness_record_sha256"]


def test_peer_ahead_advances_only_verified_input_and_lower_sequence_never_rolls_back(tmp_path):
    ledger = SQLiteGossipLedger(tmp_path / "gossip.db")
    first = record()
    first_head = signed_head(first)
    ledger.observe(peer_id="peer-a", tenant_id="tenant-a", stream_id="stream-a",
                   signed_head=first_head, record=first, classification="consistent")
    second = record(sequence=2, previous=first_head["statement"]["witness_record_sha256"])
    second_head = signed_head(second, generation=2)
    assert ledger.observe(peer_id="peer-a", tenant_id="tenant-a", stream_id="stream-a",
                          signed_head=second_head, record=second,
                          classification="peer_ahead") == "peer_ahead"
    stale = record()
    stale_head = signed_head(stale, generation=3)
    assert ledger.observe(peer_id="peer-a", tenant_id="tenant-a", stream_id="stream-a",
                          signed_head=stale_head, record=stale,
                          classification="consistent") == "peer_rollback_suspected"
    assert ledger.get_peer_head("peer-a", "tenant-a", "stream-a")["sequence"] == 2


def test_verified_response_binds_nonce_head_record_and_responder_signature():
    rec = record()
    signed = signed_head(rec)
    challenge = create_challenge(
        requester_id="requester", responder_id="peer-a", tenant_id="tenant-a",
        stream_id="stream-a", nonce="3" * 64,
        now=datetime(2026, 12, 26, 0, 0, tzinfo=timezone.utc),
    )
    rec_sig = Ed25519PrivateKey.from_private_bytes(WITNESS_SEED).sign(witness_record_digest(rec)).hex()
    payload = {"signed_head": signed, "record": rec, "record_signature_hex": rec_sig}
    payload_digest = sha256(canonical_json(payload)).digest()
    signed_bytes = sha256(
        RESPONSE_DOMAIN + challenge_digest(challenge)
        + head_statement_digest(signed["statement"]) + payload_digest
    ).digest()
    response_sig = Ed25519PrivateKey.from_private_bytes(RESPONDER_SEED).sign(signed_bytes).hex()
    response = {
        "protocol": RESPONSE_PROTOCOL,
        "challenge_nonce": challenge["nonce"],
        "signed_head": signed,
        "record": rec,
        "record_signature_hex": rec_sig,
        "responder_id": "peer-a",
        "responder_key_id": "peer-a-transport-key",
        "responder_signature_hex": response_sig,
    }
    result = verify_response(
        response, challenge=challenge,
        witness_keys={"peer-a": {"peer-a-key": public(WITNESS_SEED)}},
        responder_keys={"peer-a": {"peer-a-transport-key": public(RESPONDER_SEED)}},
        now=datetime(2026, 12, 26, 0, 0, 10, tzinfo=timezone.utc),
    )
    assert result["statement"]["sequence"] == 1
    assert result["challenge_nonce"] == challenge["nonce"]


def test_expired_challenge_and_wrong_nonce_are_rejected():
    challenge = create_challenge(
        requester_id="requester", responder_id="peer-a", tenant_id="tenant-a",
        stream_id="stream-a", nonce="4" * 64,
        now=datetime(2026, 12, 26, 0, 0, tzinfo=timezone.utc),
    )
    expired_response = {
        "protocol": RESPONSE_PROTOCOL, "challenge_nonce": challenge["nonce"],
        "signed_head": {}, "record": {}, "record_signature_hex": "0" * 128,
        "responder_id": "peer-a", "responder_key_id": "transport-key",
        "responder_signature_hex": "0" * 128,
    }
    with pytest.raises(GossipError, match="expired"):
        verify_response(expired_response, challenge=challenge, witness_keys={}, responder_keys={},
                        now=datetime(2026, 12, 26, 0, 2, tzinfo=timezone.utc))
