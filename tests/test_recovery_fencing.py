import sqlite3
import pytest

from kee.recovery_fencing import (
    FencingError, SQLiteFencingTokenStore, validate_fresh_region_evidence,
)


def test_fresh_region_evidence_accepted():
    result = validate_fresh_region_evidence(
        {"observed_at_epoch": 100, "expires_at_epoch": 160},
        now_epoch=130, max_age_seconds=45)
    assert result["age_seconds"] == 30


@pytest.mark.parametrize("evidence,now,max_age,match", [
    ({"observed_at_epoch": 80, "expires_at_epoch": 200}, 130, 30, "stale"),
    ({"observed_at_epoch": 100, "expires_at_epoch": 120}, 130, 60, "expired"),
    ({"observed_at_epoch": 140, "expires_at_epoch": 200}, 130, 60, "future"),
    ({"observed_at_epoch": 140, "expires_at_epoch": 120}, 130, 60, "future"),
])
def test_stale_expired_or_future_evidence_rejected(evidence, now, max_age, match):
    with pytest.raises(FencingError, match=match):
        validate_fresh_region_evidence(evidence, now_epoch=now, max_age_seconds=max_age)


def test_malformed_time_values_rejected_including_bool():
    with pytest.raises(FencingError, match="integer"):
        validate_fresh_region_evidence(
            {"observed_at_epoch": True, "expires_at_epoch": 200},
            now_epoch=130, max_age_seconds=60)


def test_negative_policy_limits_rejected():
    with pytest.raises(FencingError, match="non-negative"):
        validate_fresh_region_evidence(
            {"observed_at_epoch": 100, "expires_at_epoch": 200},
            now_epoch=130, max_age_seconds=-1)


def test_fencing_tokens_increase_monotonically_per_stream():
    store = SQLiteFencingTokenStore(sqlite3.connect(":memory:"))
    one = store.issue_next(tenant_ref="t", stream_ref="s", drill_id="d1",
        target_region="r2", claimed_at="now")
    two = store.issue_next(tenant_ref="t", stream_ref="s", drill_id="d2",
        target_region="r3", claimed_at="later")
    assert (one, two) == (1, 2)
    assert store.current_token(tenant_ref="t", stream_ref="s") == 2
    assert not store.is_current(tenant_ref="t", stream_ref="s", token=1)
    assert store.is_current(tenant_ref="t", stream_ref="s", token=2)


def test_stale_external_fencing_token_rejected():
    store = SQLiteFencingTokenStore(sqlite3.connect(":memory:"))
    assert store.accept_external(tenant_ref="t", stream_ref="s", token=8,
        drill_id="d8", target_region="r2", claimed_at="now")
    assert not store.accept_external(tenant_ref="t", stream_ref="s", token=7,
        drill_id="d7", target_region="r2", claimed_at="later")
    assert store.current_token(tenant_ref="t", stream_ref="s") == 8


def test_equal_token_and_duplicate_drill_claim_rejected():
    store = SQLiteFencingTokenStore(sqlite3.connect(":memory:"))
    assert store.accept_external(tenant_ref="t", stream_ref="s", token=4,
        drill_id="d4", target_region="r2", claimed_at="now")
    assert not store.accept_external(tenant_ref="t", stream_ref="s", token=4,
        drill_id="d5", target_region="r2", claimed_at="later")
    with pytest.raises(FencingError, match="duplicate"):
        store.issue_next(tenant_ref="t", stream_ref="s", drill_id="d4",
            target_region="r2", claimed_at="later")


def test_fencing_tokens_are_isolated_by_tenant_and_stream():
    store = SQLiteFencingTokenStore(sqlite3.connect(":memory:"))
    a = store.issue_next(tenant_ref="t1", stream_ref="s", drill_id="d1",
        target_region="r2", claimed_at="now")
    b = store.issue_next(tenant_ref="t2", stream_ref="s", drill_id="d1",
        target_region="r2", claimed_at="now")
    c = store.issue_next(tenant_ref="t1", stream_ref="other", drill_id="d1",
        target_region="r2", claimed_at="now")
    assert (a, b, c) == (1, 1, 1)


def test_invalid_fencing_token_types_rejected():
    store = SQLiteFencingTokenStore(sqlite3.connect(":memory:"))
    with pytest.raises(FencingError, match="positive integer"):
        store.accept_external(tenant_ref="t", stream_ref="s", token=True,
            drill_id="d", target_region="r", claimed_at="now")
