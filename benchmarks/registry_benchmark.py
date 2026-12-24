"""Reproducible micro-benchmark for local registry retrieval.

Run: python benchmarks/registry_benchmark.py --iterations 500
This measures local lookup latency only; it is not an end-to-end reasoning benchmark.
"""
from __future__ import annotations

import argparse
import json
import statistics
import time

from kee.registry import KnowledgeRegistry


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--iterations", type=int, default=200)
    args = parser.parse_args()
    if args.iterations < 1:
        parser.error("--iterations must be >= 1")

    registry = KnowledgeRegistry.default()
    samples = []
    queries = [
        ("欧姆定律 电压 电流 电阻", ["物理"]),
        ("盈亏平衡 固定成本 售价", ["商业"]),
        ("复利 本金 利率 终值", ["金融"]),
        ("供给 需求 均衡 价格", ["经济学"]),
    ]
    for index in range(args.iterations):
        query, domains = queries[index % len(queries)]
        start = time.perf_counter_ns()
        registry.search(query, domains=domains, limit=5)
        samples.append((time.perf_counter_ns() - start) / 1_000_000)

    ordered = sorted(samples)
    p95_index = min(len(ordered) - 1, int(len(ordered) * 0.95))
    print(json.dumps({
        "registry_size": registry.size,
        "iterations": args.iterations,
        "latency_ms": {
            "mean": round(statistics.mean(samples), 4),
            "median": round(statistics.median(samples), 4),
            "p95": round(ordered[p95_index], 4),
            "max": round(max(samples), 4)
        },
        "scope": "in-process local JSON registry lookup only",
        "limitations": ["not an end-to-end LLM, network retrieval, or production-scale benchmark"]
    }, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
