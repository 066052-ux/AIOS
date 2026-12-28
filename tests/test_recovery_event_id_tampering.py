from __future__ import annotations

from dataclasses import replace
import sqlite3

import pytest

from aios_harness.recovery import (
    PreparedCallState,
    RecoveryIntegrityError,
)
from test_recovery_integrity_tamper import _record, _store


def test_recovery_event_id_swap_between_records_fails_closed(tmp_path):
    """A middle event ID is part of the authenticated event identity."""
    db_path = tmp_path / "cross-record-event-id-swap.db"
    store = _store(db_path)
    record_a = replace(_record(), record_id="recovery:event-id-a")
    record_b = replace(_record(), record_id="recovery:event-id-b")

    store.create(record_a)  # global event ID 1
    store.create(record_b)  # global event ID 2
    awaiting_a = store.transition(
        record_a.record_id,
        expected_version=1,
        new_state=PreparedCallState.AWAITING_APPROVAL,
        reason_code="event-id-swap-setup",
        approval_ref="approval:event-id-swap",
    )  # global event ID 3
    store.transition(
        record_b.record_id,
        expected_version=1,
        new_state=PreparedCallState.ABORTED,
        reason_code="event-id-swap-setup",
    )  # global event ID 4
    store.transition(
        record_a.record_id,
        expected_version=awaiting_a.version,
        new_state=PreparedCallState.APPROVED,
        reason_code="event-id-swap-setup",
    )  # global event ID 5
    store.close()

    with sqlite3.connect(db_path) as raw:
        raw.execute("DROP TRIGGER prepared_call_recovery_events_no_update")
        raw.execute(
            "UPDATE prepared_call_recovery_events SET event_id = 1000 "
            "WHERE record_id = ? AND record_version = 2",
            (record_a.record_id,),
        )
        raw.execute(
            "UPDATE prepared_call_recovery_events SET event_id = 3 "
            "WHERE record_id = ? AND record_version = 2",
            (record_b.record_id,),
        )
        raw.execute(
            "UPDATE prepared_call_recovery_events SET event_id = 4 "
            "WHERE record_id = ? AND record_version = 2",
            (record_a.record_id,),
        )

    reopened = _store(db_path)
    try:
        with pytest.raises(RecoveryIntegrityError):
            reopened.get(record_a.record_id)
        with pytest.raises(RecoveryIntegrityError):
            reopened.get(record_b.record_id)
    finally:
        reopened.close()
