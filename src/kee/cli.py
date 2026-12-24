"""Command-line interface for the KEE minimum core."""
from __future__ import annotations

import argparse
import json
import sys

from .core import KEEEngine, KEEError, KEERequest, TaskType
from .registry import KnowledgeRegistry


def main() -> int:
    parser = argparse.ArgumentParser(prog="kee", description="Knowledge Evolution Engine")
    parser.add_argument("query", help="Natural-language task or question")
    parser.add_argument("--task", choices=[x.value for x in TaskType], help="Explicit task class")
    parser.add_argument("--domains", nargs="*", default=[], help="Domain hints")
    parser.add_argument("--search-knowledge", action="store_true", help="Search the built-in formula/model registry")
    parser.add_argument("--type", dest="types", nargs="*", choices=["formula", "model"], default=["formula", "model"])
    parser.add_argument("--limit", type=int, default=5)
    args = parser.parse_args()
    try:
        request = KEERequest(
            query=args.query,
            task_type=TaskType(args.task) if args.task else None,
            context={"domains": args.domains},
        )
        result = KEEEngine().run(request)
        output = {
            "status": result.status,
            "task_type": result.task_type,
            "problem": result.problem,
            "next_actions": result.next_actions,
            "limitations": result.limitations,
        }
        if args.search_knowledge:
            registry = KnowledgeRegistry.default()
            candidates = registry.search(args.query, domains=args.domains, types=args.types, limit=args.limit)
            output["knowledge_candidates"] = [
                {
                    "id": x.id, "type": x.type, "title": x.title, "expression": x.expression,
                    "domains": x.domains, "status": x.status, "score": x.score,
                    "matched_terms": x.matched_terms, "assumptions": x.assumptions,
                    "validity": x.validity, "symbols": x.symbols, "provenance": x.provenance,
                } for x in candidates
            ]
        print(json.dumps(output, ensure_ascii=False, indent=2))
        return 0
    except (KEEError, ValueError) as exc:
        print(json.dumps({"error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
