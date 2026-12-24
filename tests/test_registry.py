from kee.registry import KnowledgeRegistry


def test_default_registry_loads_and_has_formulas_and_models():
    registry = KnowledgeRegistry.default()
    assert registry.size >= 5
    results = registry.search("欧姆定律 电压 电流 电阻", domains=["物理"])
    assert results
    assert results[0].id == "formula.ohms_law"


def test_domain_and_keyword_matching_returns_relevant_candidates():
    registry = KnowledgeRegistry.default()
    results = registry.search("盈亏平衡销量 固定成本 售价", domains=["商业"])
    assert results
    assert results[0].id == "formula.break_even_units"


def test_can_filter_by_record_type():
    registry = KnowledgeRegistry.default()
    results = registry.search("供给 需求 均衡 价格", domains=["经济学"], types=["model"])
    assert results
    assert all(item.type == "model" for item in results)


def test_provisional_candidates_can_be_excluded():
    registry = KnowledgeRegistry.default()
    results = registry.search("供给 需求 均衡 价格", domains=["经济学"], types=["model"], include_provisional=False)
    assert all(item.status == "verified" for item in results)


def test_bad_query_and_limits_rejected():
    registry = KnowledgeRegistry.default()
    for kwargs in ({"query": ""}, {"query": "x", "limit": 0}, {"query": "x", "min_score": 2}):
        try:
            registry.search(**kwargs)
        except ValueError:
            continue
        raise AssertionError("expected ValueError")
