from kee import KEEEngine, KEERequest

result = KEEEngine().run(
    KEERequest(
        "分析企业知识库的检索效率",
        context={"domains": ["information retrieval", "software engineering"]},
    )
)

print(result)
