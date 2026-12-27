from datetime import datetime, timedelta, timezone

import pytest

from kee.retention_policy import RetentionPolicy
from kee.retention_maintenance import RetentionMaintenanceError, run_retention_maintenance


NOW = datetime(2026, 12, 27, 12, 0, tzinfo=timezone.utc)


def policy():
    return RetentionPolicy(
        version="test-v1", max_accepted_age_seconds=300,
        max_future_skew_seconds=30, clock_error_bound_seconds=5,
        retry_recovery_seconds=600, safety_margin_seconds=20,
    )


class Replay:
    def __init__(self, inbox, pending):
        self.inbox = inbox
        self.pending = pending
        self.calls = []

    def delete_received_before(self, cutoff, *, batch_size):
        self.calls.append(("inbox", cutoff, batch_size))
        count = min(self.inbox, batch_size)
        self.inbox -= count
        return count

    def delete_expired_pending_requests(self, now, *, grace_seconds, batch_size):
        self.calls.append(("pending", now, grace_seconds, batch_size))
        count = min(self.pending, batch_size)
        self.pending -= count
        return count


class Requests:
    def __init__(self, count):
        self.count = count
        self.calls = []

    def delete_processed_before(self, cutoff, *, batch_size):
        self.calls.append((cutoff, batch_size))
        count = min(self.count, batch_size)
        self.count -= count
        return count


def test_uses_one_fixed_cutoff_and_drains_in_bounded_batches():
    replay, requests = Replay(7, 2), Requests(5)
    sleeps = []
    result = run_retention_maintenance(
        policy=policy(), replay_store=replay, request_store=requests,
        now=NOW, batch_size=3, max_batches_per_operation=5,
        batch_pause_seconds=0.25, sleep=sleeps.append,
    )
    assert result["status"] == "completed"
    assert result["operations"]["inbox_terminal"]["deleted_rows"] == 7
    assert result["operations"]["inbox_terminal"]["batches"] == 4
    assert result["operations"]["processed_requests"]["deleted_rows"] == 5
    assert len({call[1] for call in replay.calls if call[0] == "inbox"}) == 1
    assert len({call[0] for call in requests.calls}) == 1
    assert all(call[2] == 620 for call in replay.calls if call[0] == "pending")
    assert sleeps


def test_reports_backlog_when_batch_cap_is_reached():
    replay, requests = Replay(100, 0), Requests(0)
    result = run_retention_maintenance(
        policy=policy(), replay_store=replay, request_store=requests,
        now=NOW, batch_size=10, max_batches_per_operation=2,
    )
    assert result["status"] == "completed_with_backlog"
    assert result["operations"]["inbox_terminal"]["deleted_rows"] == 20
    assert result["operations"]["inbox_terminal"]["batch_limit_reached"] is True


def test_retries_only_sqlite_busy_or_locked_errors():
    class BusyReplay(Replay):
        def __init__(self):
            super().__init__(1, 0)
            self.failures = 2

        def delete_received_before(self, cutoff, *, batch_size):
            if self.failures:
                self.failures -= 1
                raise __import__("sqlite3").OperationalError("database is locked")
            return super().delete_received_before(cutoff, batch_size=batch_size)

    replay, requests, sleeps = BusyReplay(), Requests(0), []
    result = run_retention_maintenance(
        policy=policy(), replay_store=replay, request_store=requests,
        now=NOW, max_retries=2, retry_base_seconds=0.1,
        sleep=sleeps.append, jitter=lambda low, high: low,
    )
    assert result["operations"]["inbox_terminal"]["deleted_rows"] == 1
    assert len(sleeps) == 2


def test_permanent_errors_are_not_retried():
    replay, requests, sleeps = Replay(1, 0), Requests(0), []
    replay.delete_received_before = lambda *args, **kwargs: (_ for _ in ()).throw(ValueError("bad timestamp"))
    with pytest.raises(ValueError, match="bad timestamp"):
        run_retention_maintenance(
            policy=policy(), replay_store=replay, request_store=requests,
            now=NOW, sleep=sleeps.append,
        )
    assert sleeps == []


@pytest.mark.parametrize("kwargs", [
    {"batch_size": 0}, {"max_batches_per_operation": 0},
    {"batch_pause_seconds": -1}, {"max_retries": -1},
    {"retry_base_seconds": -1},
])
def test_rejects_invalid_limits(kwargs):
    replay, requests = Replay(0, 0), Requests(0)
    with pytest.raises(RetentionMaintenanceError):
        run_retention_maintenance(
            policy=policy(), replay_store=replay, request_store=requests,
            now=NOW, **kwargs,
        )


def test_rejects_naive_or_non_utc_now():
    replay, requests = Replay(0, 0), Requests(0)
    with pytest.raises(Exception):
        run_retention_maintenance(
            policy=policy(), replay_store=replay, request_store=requests,
            now=datetime(2026, 12, 27, 12),
        )
