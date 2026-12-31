from dataclasses import replace
from datetime import datetime, timedelta, timezone
import hashlib
import json

import pytest

from aios_harness.recovery import (
    ReconciliationAttestation,
    ReconciliationDisposition,
)


def _attestation(**updates):
    issued = datetime.now(timezone.utc)
    values = {
        "attestation_id": "attestation:1",
        "record_id": "recovery:1",
        "expected_record_version": 7,
        "run_id": "run:1",
        "task_id": "task:1",
        "plan_id": "plan:1",
        "plan_version": 2,
        "step_id": "step:1",
        "tenant_scope": "tenant:1",
        "actor_ref": "actor:1",
        "tool_name": "crm",
        "tool_version": "v1",
        "action": "update",
        "resource_ref": "customer:1",
        "argument_digest": "a" * 64,
        "tool_spec_digest": "b" * 64,
        "approval_ref": "approval:1",
        "reconciler_principal_ref": "principal:1",
        "authorization_grant_ref": "grant:1",
        "evidence_refs": ("crm-event:version:4",),
        "evidence_manifest_digest": "c" * 64,
        "disposition": ReconciliationDisposition.EFFECT_CONFIRMED,
        "finding_code": "external_effect_verified",
        "issued_at": issued.isoformat(),
        "expires_at": (issued + timedelta(minutes=5)).isoformat(),
        "issuer_key_id": "kms:reconciliation:v1",
        "signature": b"signature",
    }
    values.update(updates)
    return ReconciliationAttestation(**values)


def test_attestation_canonical_payload_is_deterministic_and_excludes_signature():
    first = _attestation()
    second = replace(first, signature=b"different-signature")

    assert first.canonical_payload() == second.canonical_payload()
    claims = json.loads(first.canonical_payload())
    assert claims["disposition"] == "effect_confirmed"
    assert claims["evidence_refs"] == ["crm-event:version:4"]
    assert "signature" not in claims


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("expected_record_version", True),
        ("plan_version", 0),
        ("argument_digest", "not-a-digest"),
        ("tool_spec_digest", "A" * 64),
        ("evidence_manifest_digest", "d" * 63),
        ("evidence_refs", ()),
        ("evidence_refs", ("same", "same")),
        ("disposition", "effect_confirmed"),
        ("signature", b""),
    ],
)
def test_attestation_rejects_invalid_claim_shapes(field, value):
    with pytest.raises(ValueError):
        _attestation(**{field: value})


def test_attestation_rejects_expiry_before_issue_time():
    issued = datetime.now(timezone.utc)
    with pytest.raises(ValueError, match="expires_at"):
        _attestation(
            issued_at=issued.isoformat(),
            expires_at=(issued - timedelta(seconds=1)).isoformat(),
        )


def test_attestation_binds_version_and_evidence_manifest_in_signed_payload():
    original = _attestation()
    changed_version = replace(original, expected_record_version=8)
    changed_manifest = replace(original, evidence_manifest_digest="e" * 64)

    assert original.canonical_payload() != changed_version.canonical_payload()
    assert original.canonical_payload() != changed_manifest.canonical_payload()
