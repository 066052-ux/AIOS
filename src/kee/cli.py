"""Command-line interface for the KEE minimum core."""
from __future__ import annotations

import argparse
import json
import sys

from .core import KEEEngine, KEEError, KEERequest, TaskType


def main() -> int:
    parser = argparse.ArgumentParser(prog="kee", description="Knowledge Evolution Engine")
    parser.add_argument("query", help="Natural-language task or question")
    parser.add_argument("--task", choices=[x.value for x in TaskType], help="Explicit task class")
    parser.add_argument("--domains", nargs="*", default=[], help="Domain hints")
    args = parser.parse_args()
    try:
        request = KEERequest(
            query=args.query,
            task_type=TaskType(args.task) if args.task else None,
            context={"domains": args.domains},
        )
        result = KEEEngine().run(request)
        print(json.dumps({
            "status": result.status,
            "task_type": result.task_type,
            "problem": result.problem,
            "next_actions": result.next_actions,
            "limitations": result.limitations,
        }, ensure_ascii=False, indent=2))
        return 0
    except KEEError as exc:
        print(json.dumps({"error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
