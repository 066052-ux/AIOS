from kee.registry import KnowledgeRegistry


def test_default_registry_loads_and_has_formulas_and_models():
    registry = KnowledgeRegistry.default()
    assert registry.size >= 5
    results = registry.search("欧姆定律 电压 电流 电阻", domains=["物理"])
    assert results and results[0].id == "formula.ohms_law"


def test_domain_and_keyword_matching_returns_relevant_candidates():
    results = KnowledgeRegistry.default().search("盈亏平衡销量 固定成本 售价", domains=["商业"])
    assert results and results[0].id == "formula.break_even_units"


def test_can_filter_by_record_type():
    results = KnowledgeRegistry.default().search("供给 需求 均衡 价格", domains=["经济学"], types=["model"])
    assert results and all(item.type == "model" for item in results)


def test_provisional_candidates_can_be_excluded():
    results = KnowledgeRegistry.default().search("供给 需求 均衡 价格", domains=["经济学"], types=["model"], include_provisional=False)
    assert all(item.status == "verified" for item in results)


def test_bad_query_and_limits_rejected():
    registry = KnowledgeRegistry.default()
    for kwargs in ({"query": ""}, {"query": "x", "limit": 0}, {"query": "x", "min_score": 2}):
        try:
            registry.search(**kwargs)
        except ValueError:
            continue
        raise AssertionError("expected ValueError")


def test_search_report_exposes_catalog_and_query_trace():
    report = KnowledgeRegistry.default().search_report("Ohm voltage current", domains=["physics"])
    assert report.catalog_version == "1.0.0" and report.query_terms
    assert report.returned_count == len(report.results)
    assert report.results[0].id == "formula.ohms_law"


def test_registry_audit_counts_status_and_flags_duplicates_without_deleting():
    report = KnowledgeRegistry.default().audit()
    assert report["record_count"] == 7
    assert report["status_counts"]["verified"] >= 1
    assert report["duplicate_fingerprint_groups"] == []


def test_unknown_or_deprecated_records_are_never_returned():
    registry = KnowledgeRegistry([{"id":"f1","type":"formula","title":"test","expression":"x=y",
        "domain":["math"],"keywords":["test"],"status":"unknown","provenance":[{"source_id":"s"}]}])
    assert registry.search("test", domains=["math"]) == []


def test_duplicate_fingerprints_are_reported_not_silently_removed():
    base = {"type":"formula","title":"one","expression":"F=m*a","domain":["physics"],
        "keywords":["force"],"status":"verified","provenance":[{"source_id":"s"}]}
    registry = KnowledgeRegistry([dict(base, id="one"), dict(base, id="two")])
    assert registry.audit()["duplicate_fingerprint_groups"] == [["one", "two"]]
    assert registry.size == 2
