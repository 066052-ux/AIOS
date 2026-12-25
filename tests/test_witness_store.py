from concurrent.futures import ThreadPoolExecutor
import sqlite3

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from kee.anchor_protocol import PROTOCOL, sign_checkpoint
from kee.anchor_store import SQLiteAnchorService, AnchorConflictError
from kee.witness_store import (
    Ed25519WitnessSigner, SQLiteWitnessStore, WitnessConflictError,
    WitnessAuthenticationError, verify_witness_record,
)

PRODUCER_SEED = bytes(range(32))
ANCHOR_SEED = bytes(reversed(range(32)))
WITNESS_SEED = b"w" * 32
PRODUCER_PUBLIC = Ed25519PrivateKey.from_private_bytes(PRODUCER_SEED).public_key().public_bytes(
    encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)
ANCHOR_PUBLIC = Ed25519PrivateKey.from_private_bytes(ANCHOR_SEED).public_key().public_bytes(
    encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)
WITNESS_PUBLIC = Ed25519PrivateKey.from_private_bytes(WITNESS_SEED).public_key().public_bytes(
    encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)


def envelope(**changes):
    value = {
        "protocol": PROTOCOL, "tenant_id": "tenant-a", "stream_id": "audit-main",
        "sequence": 1, "previous_checkpoint_sha256": None,
        "local_head_sha256": "a" * 64, "event_count": 1, "digest_version": 1,
        "schema_version": 1, "created_at": "2026-12-25T12:00:00Z",
        "producer_id": "kee-host", "key_id": "producer-key-1",
        "signature_algorithm": "Ed25519",
    }
    value.update(changes)
    return value


def make_anchor(path, clock=lambda: "2026-12-25T12:00:01Z"):
    return SQLiteAnchorService(
        path, producer_keys={"producer-key-1": PRODUCER_PUBLIC},
        anchor_key_id="anchor-key-1", anchor_private_key=ANCHOR_SEED, clock=clock)


def make_witness(path, signer=None, clock=lambda: "2026-12-25T12:00:02Z"):
    return SQLiteWitnessStore(
        path, witness_id="witness-east",
        signer=signer or Ed25519WitnessSigner(key_id="witness-key-1", private_key=WITNESS_SEED),
        clock=clock)


def anchored(store, item):
    return store.submit_checkpoint(item, sign_checkpoint(item, PRODUCER_SEED))


def submit(witness, item, result):
    return witness.submit_receipt(
        envelope=item, receipt=result["receipt"],
        anchor_signature=bytes.fromhex(result["signature_hex"]),
        anchor_public_key=ANCHOR_PUBLIC,
    )


def test_witnesses_verified_anchor_receipt_and_signature(tmp_path):
    item = envelope()
    anchor_result = anchored(make_anchor(tmp_path / "anchor.db"), item)
    witness = make_witness(tmp_path / "witness.db")
    result = submit(witness, item, anchor_result)
    assert result["status"] == "witnessed"
    assert result["record"]["sequence"] == 1
    assert verify_witness_record(
        result["record"], bytes.fromhex(result["signature_hex"]), WITNESS_PUBLIC)
    assert witness.get_head("tenant-a", "audit-main")["last_sequence"] == 1


def test_exact_retry_returns_original_record_and_signature(tmp_path):
    item = envelope()
    anchored_result = anchored(make_anchor(tmp_path / "anchor.db"), item)
    witness = make_witness(tmp_path / "witness.db")
    first = submit(witness, item, anchored_result)
    retry = submit(witness, item, anchored_result)
    assert retry["status"] == "already_witnessed"
    assert retry["record"] == first["record"]
    assert retry["signature_hex"] == first["signature_hex"]


def test_invalid_anchor_signature_is_rejected_without_state_change(tmp_path):
    item = envelope()
    result = anchored(make_anchor(tmp_path / "anchor.db"), item)
    witness = make_witness(tmp_path / "witness.db")
    with pytest.raises(WitnessAuthenticationError):
        witness.submit_receipt(
            envelope=item, receipt=result["receipt"], anchor_signature=b"x" * 64,
            anchor_public_key=ANCHOR_PUBLIC)
    assert witness.get_head("tenant-a", "audit-main") is None


def test_same_sequence_fork_is_rejected_without_head_change(tmp_path):
    anchor = make_anchor(tmp_path / "anchor.db")
    first = envelope()
    first_result = anchored(anchor, first)
    witness = make_witness(tmp_path / "witness.db")
    submit(witness, first, first_result)

    fork = envelope(local_head_sha256="b" * 64)
    # A distinct anchor can legitimately sign a conflicting genesis receipt.
    fork_anchor = make_anchor(tmp_path / "fork-anchor.db")
    fork_result = anchored(fork_anchor, fork)
    with pytest.raises(WitnessConflictError, match="different anchor receipt"):
        submit(witness, fork, fork_result)
    assert witness.get_head("tenant-a", "audit-main")["last_sequence"] == 1


def test_successor_requires_previous_anchor_checkpoint(tmp_path):
    anchor = make_anchor(tmp_path / "anchor.db")
    first = envelope()
    first_result = anchored(anchor, first)
    second = envelope(
        sequence=2,
        previous_checkpoint_sha256=first_result["receipt"]["checkpoint_sha256"],
        local_head_sha256="b" * 64, event_count=2,
        created_at="2026-12-25T12:01:00Z",
    )
    second_result = anchored(anchor, second)
    witness = make_witness(tmp_path / "witness.db")
    submit(witness, first, first_result)
    result = submit(witness, second, second_result)
    assert result["record"]["sequence"] == 2
    assert result["record"]["previous_witness_record_sha256"] is not None
    assert verify_witness_record(
        result["record"], bytes.fromhex(result["signature_hex"]), WITNESS_PUBLIC)


def test_gap_and_lower_sequence_are_rejected(tmp_path):
    anchor = make_anchor(tmp_path / "anchor.db")
    first = envelope()
    first_result = anchored(anchor, first)
    second = envelope(sequence=2, previous_checkpoint_sha256=first_result["receipt"]["checkpoint_sha256"],
                      local_head_sha256="b" * 64, event_count=2,
                      created_at="2026-12-25T12:01:00Z")
    second_result = anchored(anchor, second)
    witness_path = tmp_path / "witness.db"
    witness = make_witness(witness_path)
    with pytest.raises(WitnessConflictError, match="first witnessed receipt must be sequence 1"):
        submit(witness, second, second_result)

    submit(witness, first, first_result)
    submit(witness, second, second_result)

    # Simulate loss of an old row while the durable monotonic head remains.
    # A replay of that now-missing lower sequence must not roll the head back.
    with sqlite3.connect(witness_path) as db:
        db.execute(
            "DELETE FROM kee_witness_records WHERE tenant_id=? AND stream_id=? AND sequence=?",
            ("tenant-a", "audit-main", 1),
        )
    with pytest.raises(WitnessConflictError, match="lower sequence"):
        submit(witness, first, first_result)


def test_signer_failure_does_not_persist_record_or_advance_head(tmp_path):
    class BrokenSigner:
        key_id = "witness-key-1"
        def sign_digest(self, digest):
            raise RuntimeError("signer unavailable")

    item = envelope()
    result = anchored(make_anchor(tmp_path / "anchor.db"), item)
    witness = make_witness(tmp_path / "witness.db", signer=BrokenSigner())
    with pytest.raises(RuntimeError, match="signer unavailable"):
        submit(witness, item, result)
    assert witness.get_head("tenant-a", "audit-main") is None
    assert witness.get_record("tenant-a", "audit-main", 1) is None


def test_database_failure_rolls_back_record_and_head(tmp_path):
    path = tmp_path / "witness.db"
    item = envelope()
    result = anchored(make_anchor(tmp_path / "anchor.db"), item)
    witness = make_witness(path)
    with sqlite3.connect(path) as db:
        db.execute("""CREATE TRIGGER reject_witness_head BEFORE INSERT ON kee_witness_heads
                      BEGIN SELECT RAISE(ABORT, 'simulated head failure'); END""")
    with pytest.raises(sqlite3.IntegrityError, match="simulated head failure"):
        submit(witness, item, result)
    assert witness.get_head("tenant-a", "audit-main") is None
    assert witness.get_record("tenant-a", "audit-main", 1) is None


def test_witness_record_survives_restart(tmp_path):
    item = envelope()
    result = anchored(make_anchor(tmp_path / "anchor.db"), item)
    path = tmp_path / "witness.db"
    first = submit(make_witness(path), item, result)
    reopened = make_witness(path)
    stored = reopened.get_record("tenant-a", "audit-main", 1)
    assert stored["record"] == first["record"]
    assert stored["signature_hex"] == first["signature_hex"]


def test_concurrent_conflicting_genesis_has_one_witness_winner(tmp_path):
    anchor1 = make_anchor(tmp_path / "anchor1.db")
    anchor2 = make_anchor(tmp_path / "anchor2.db")
    item1, item2 = envelope(local_head_sha256="1" * 64), envelope(local_head_sha256="2" * 64)
    result1, result2 = anchored(anchor1, item1), anchored(anchor2, item2)
    witness = make_witness(tmp_path / "witness.db")

    def attempt(args):
        item, result = args
        try:
            return submit(witness, item, result)["status"]
        except WitnessConflictError:
            return "conflict"

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(attempt, [(item1, result1), (item2, result2)]))
    assert sorted(outcomes) == ["conflict", "witnessed"]
    assert witness.get_head("tenant-a", "audit-main")["last_sequence"] == 1
