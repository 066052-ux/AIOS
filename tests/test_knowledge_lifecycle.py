import pytest

from kee.knowledge_lifecycle import KnowledgeLifecycle


def record(status="provisional", expression="V = I * R"):
    return {
        "id": "formula.ohms", "type": "formula", "title": "Ohm law",
        "expression": expression, "domain": ["physics"], "keywords": ["voltage"],
        "status": status, "provenance": [{"source_id": "textbook"}],
    }


def approved(engine, change_id, operation, **kwargs):
    engine.propose(change_id=change_id, operation=operation, record_id="formula.ohms",
                   reason="reviewed change", **kwargs)
    engine.decide(change_id, "approve", reviewer="reviewer-1")


def test_create_requires_approval_and_increments_catalog_version():
    engine = KnowledgeLifecycle([])
    payload = record()
    engine.propose(change_id="c1", operation="create", record_id=payload["id"],
                   payload=payload, reason="add formula")
    with pytest.raises(ValueError, match="only approved"):
        engine.apply("c1", reviewer="reviewer-1")
    engine.decide("c1", "approve", reviewer="reviewer-1")
    engine.apply("c1", reviewer="reviewer-1")
    assert engine.version == 2
    assert engine.records["formula.ohms"]["status"] == "provisional"


def test_create_cannot_overwrite_or_add_verified_knowledge():
    engine = KnowledgeLifecycle([record()])
    with pytest.raises(ValueError, match="cannot overwrite"):
        engine.propose(change_id="c1", operation="create", record_id="formula.ohms",
                       payload=record(), reason="duplicate")
    payload = record(status="verified")
    with pytest.raises(ValueError, match="cannot introduce verified"):
        KnowledgeLifecycle([]).propose(change_id="c2", operation="create",
            record_id=payload["id"], payload=payload, reason="unreviewed")


def test_update_checks_hash_and_cannot_promote_to_verified():
    engine = KnowledgeLifecycle([record()])
    payload = record(expression="V = I × R")
    approved(engine, "c1", "update", payload=payload)
    engine._catalog["formula.ohms"]["expression"] = "changed out of band"
    with pytest.raises(ValueError, match="stale before_hash"):
        engine.apply("c1", reviewer="reviewer-1")

    engine2 = KnowledgeLifecycle([record()])
    payload2 = record(status="verified")
    with pytest.raises(ValueError, match="cannot promote"):
        engine2.propose(change_id="c2", operation="update",
                        record_id="formula.ohms", payload=payload2, reason="promotion")


def test_deprecate_restore_and_rollback_preserve_history():
    engine = KnowledgeLifecycle([record(status="verified")])
    approved(engine, "deprecate-1", "deprecate")
    engine.apply("deprecate-1", reviewer="reviewer-1")
    assert engine.records["formula.ohms"]["status"] == "deprecated"

    approved(engine, "restore-1", "restore")
    engine.apply("restore-1", reviewer="reviewer-1")
    assert engine.records["formula.ohms"]["status"] == "verified"

    engine.rollback("restore-1", reviewer="reviewer-2")
    assert engine.records["formula.ohms"]["status"] == "deprecated"
    assert engine.version == 4
    assert [x["event"] for x in engine.events][-1] == "rolled_back"


def test_stale_catalog_version_blocks_apply():
    engine = KnowledgeLifecycle([record()])
    approved(engine, "c1", "update", payload=record(expression="V=IR"))
    engine.version += 1
    with pytest.raises(ValueError, match="stale base version"):
        engine.apply("c1", reviewer="reviewer-1")


def test_audit_marks_missing_quality_and_freshness_as_unknown():
    engine = KnowledgeLifecycle([record()])
    audit = engine.audit()
    assert audit["missing_source_quality"] == ["formula.ohms"]
    assert audit["source_freshness_unknown"] == ["formula.ohms"]


def test_report_exposes_hash_version_and_append_only_events():
    engine = KnowledgeLifecycle([record()])
    approved(engine, "c1", "deprecate")
    engine.apply("c1", reviewer="reviewer-1")
    report = engine.report()
    assert report.catalog_version == 2
    assert len(report.events) == 3
    assert report.catalog_hash == engine.catalog_hash


def test_duplicate_initial_record_ids_are_rejected():
    with pytest.raises(ValueError, match="duplicate record id"):
        KnowledgeLifecycle([record(), record()])
