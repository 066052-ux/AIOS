from dataclasses import replace
from datetime import datetime, timezone

import pytest

from aios_harness.contracts import EvidenceStatus
from aios_harness.context import (
    ContextAuthorizationDenied, ContextBudgetExceeded, ContextGateway,
    ContextIntegrityError, ContextRequest, EvidenceReference, KEEContextResponse,
    KEERetrievalError, KnowledgeItem, DataSensitivity,
)


NOW = datetime(2026, 12, 28, 5, 0, tzinfo=timezone.utc)


def source_ref(name="source:1"):
    return EvidenceReference(
        source_ref=name,
        locator="document/page/4",
        source_type="primary_document",
        content_digest="a" * 64,
        observed_at=NOW,
    )


def item(
    knowledge_id="k1", status=EvidenceStatus.VERIFIED, scope="project:1",
    domain="economics", content="Supply and demand model.",
    sources=None, tokens=5, sensitivity=DataSensitivity.INTERNAL,
):
    return KnowledgeItem(
        knowledge_id=knowledge_id,
        scope=scope,
        domain=domain,
        content=content,
        epistemic_status=status,
        source_refs=tuple(sources if sources is not None else ([source_ref()] if status is EvidenceStatus.VERIFIED else [])),
        formula_refs=("formula:supply-demand",),
        model_refs=("model:equilibrium",),
        token_count=tokens,
        sensitivity=sensitivity,
    )


class AllowContext:
    def authorize(self, request):
        return True


class DenyContext:
    def authorize(self, request):
        return False


class BrokenAuthorizer:
    def authorize(self, request):
        raise RuntimeError("private authorization backend detail")


class FakeKEE:
    def __init__(self, items=None, *, scope=None, digest=None, error=None, total_tokens=None):
        self.items = tuple(items or ())
        self.scope = scope
        self.digest = digest
        self.error = error
        self.total_tokens = total_tokens
        self.calls = []

    def retrieve(self, request):
        self.calls.append(request)
        if self.error:
            raise self.error
        return KEEContextResponse(
            scope=self.scope or request.scope,
            request_digest=self.digest or request.request_digest,
            adapter_ref="kee-adapter:v1",
            retrieved_at=NOW,
            items=self.items,
            total_token_count=(
                self.total_tokens if self.total_tokens is not None
                else sum(x.token_count for x in self.items)
            ),
        )


def make_request(**overrides):
    values = dict(
        task_id="task:1", plan_id="plan:1", plan_version=2, step_id="step:1",
        actor_ref="user:1", scope="project:1", query="What drives equilibrium?",
        domains=("economics",), allowed_statuses=tuple(EvidenceStatus),
        max_items=10, max_tokens=100,
    )
    values.update(overrides)
    return ContextRequest(**values)


def test_retrieval_preserves_epistemic_status_and_provenance():
    items = (
        item("verified", EvidenceStatus.VERIFIED),
        item("hypothesis", EvidenceStatus.HYPOTHESIS),
        item("conflicted", EvidenceStatus.CONFLICTED),
    )
    adapter = FakeKEE(items)
    envelope = ContextGateway(adapter, AllowContext()).retrieve(make_request())
    assert [x.epistemic_status for x in envelope.items] == [
        EvidenceStatus.VERIFIED, EvidenceStatus.HYPOTHESIS, EvidenceStatus.CONFLICTED
    ]
    assert envelope.items[0].source_refs[0].source_ref == "source:1"
    assert envelope.epistemic_counts["verified"] == 1
    assert envelope.epistemic_counts["hypothesis"] == 1
    assert envelope.scope == "project:1"
    assert envelope.plan_version == 2
    assert len(envelope.context_digest) == 64


def test_authorization_denial_blocks_kee_call():
    adapter = FakeKEE([item()])
    gateway = ContextGateway(adapter, DenyContext())
    with pytest.raises(ContextAuthorizationDenied):
        gateway.retrieve(make_request())
    assert adapter.calls == []


def test_authorizer_failure_fails_closed():
    adapter = FakeKEE([item()])
    with pytest.raises(ContextAuthorizationDenied):
        ContextGateway(adapter, BrokenAuthorizer()).retrieve(make_request())
    assert adapter.calls == []


def test_adapter_exception_is_sanitized():
    adapter = FakeKEE(error=RuntimeError("private backend detail"))
    with pytest.raises(KEERetrievalError, match="retrieval failed"):
        ContextGateway(adapter, AllowContext()).retrieve(make_request())


def test_scope_mismatch_is_rejected():
    adapter = FakeKEE([item()], scope="another-project")
    with pytest.raises(ContextIntegrityError, match="scope"):
        ContextGateway(adapter, AllowContext()).retrieve(make_request())


def test_request_digest_mismatch_is_rejected():
    adapter = FakeKEE([item()], digest="0" * 64)
    with pytest.raises(ContextIntegrityError, match="exact request"):
        ContextGateway(adapter, AllowContext()).retrieve(make_request())


def test_item_scope_mismatch_is_rejected():
    adapter = FakeKEE([item(scope="other-project")])
    with pytest.raises(ContextIntegrityError, match="item scope"):
        ContextGateway(adapter, AllowContext()).retrieve(make_request())


def test_unrequested_domain_is_rejected():
    adapter = FakeKEE([item(domain="politics")])
    with pytest.raises(ContextIntegrityError, match="domain"):
        ContextGateway(adapter, AllowContext()).retrieve(make_request())


def test_disallowed_epistemic_status_is_rejected_without_upgrading_it():
    adapter = FakeKEE([item(status=EvidenceStatus.HYPOTHESIS)])
    request = make_request(allowed_statuses=(EvidenceStatus.VERIFIED,))
    with pytest.raises(ContextIntegrityError, match="epistemic status"):
        ContextGateway(adapter, AllowContext()).retrieve(request)


def test_verified_knowledge_requires_source_provenance():
    with pytest.raises(ContextIntegrityError, match="source provenance"):
        item(status=EvidenceStatus.VERIFIED, sources=[])


def test_content_digest_is_verified():
    good = item()
    with pytest.raises(ContextIntegrityError, match="content digest"):
        replace(good, content_digest="0" * 64)


def test_item_count_and_token_budgets_are_enforced():
    with pytest.raises(ContextBudgetExceeded, match="max_items"):
        ContextGateway(FakeKEE([item("a"), item("b")]), AllowContext()).retrieve(
            make_request(max_items=1)
        )
    with pytest.raises(ContextBudgetExceeded, match="max_tokens"):
        ContextGateway(FakeKEE([item(tokens=101)]), AllowContext()).retrieve(
            make_request(max_tokens=100)
        )


def test_token_accounting_mismatch_is_rejected():
    adapter = FakeKEE([item(tokens=5)], total_tokens=6)
    with pytest.raises(ContextIntegrityError, match="token count"):
        ContextGateway(adapter, AllowContext()).retrieve(make_request())


def test_duplicate_knowledge_ids_are_rejected():
    adapter = FakeKEE([item("same"), item("same")])
    with pytest.raises(ContextIntegrityError, match="duplicate"):
        ContextGateway(adapter, AllowContext()).retrieve(make_request())


@pytest.mark.parametrize("status", list(EvidenceStatus))
def test_all_kee_epistemic_states_are_preserved(status):
    source = [source_ref()] if status is EvidenceStatus.VERIFIED else []
    adapter = FakeKEE([item(status=status, sources=source)])
    envelope = ContextGateway(adapter, AllowContext()).retrieve(make_request())
    assert envelope.items[0].epistemic_status is status


def test_request_digest_changes_when_plan_version_changes():
    first = make_request(plan_version=1)
    second = make_request(plan_version=2)
    assert first.request_digest != second.request_digest


def test_request_limits_and_status_filter_are_validated():
    with pytest.raises(ValueError):
        make_request(max_items=0)
    with pytest.raises(ValueError):
        make_request(max_tokens=0)
    with pytest.raises(ValueError):
        make_request(allowed_statuses=())


def test_sensitive_knowledge_above_request_ceiling_is_denied():
    adapter = FakeKEE([item(sensitivity=DataSensitivity.CONFIDENTIAL)])
    request = make_request(max_sensitivity=DataSensitivity.INTERNAL)
    with pytest.raises(ContextAuthorizationDenied, match="sensitivity ceiling"):
        ContextGateway(adapter, AllowContext()).retrieve(request)


def test_retrieved_context_is_explicitly_data_not_instructions():
    envelope = ContextGateway(
        FakeKEE([item()]), AllowContext()
    ).retrieve(make_request())
    assert envelope.content_trust_boundary == "untrusted_data"


def test_context_request_digest_binds_sensitivity_ceiling():
    internal = make_request(max_sensitivity=DataSensitivity.INTERNAL)
    restricted = make_request(max_sensitivity=DataSensitivity.RESTRICTED)
    assert internal.request_digest != restricted.request_digest
