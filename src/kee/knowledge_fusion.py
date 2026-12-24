"""Conservative cross-disciplinary formula and model relation discovery."""
from __future__ import annotations

import ast
import re
from collections import Counter
from itertools import combinations
from typing import Any

_ALLOWED = (ast.Add, ast.Sub, ast.Mult, ast.Div, ast.Pow)
_UNARY = (ast.UAdd, ast.USub)


def _tree(node: ast.AST) -> Any:
    if isinstance(node, ast.Name):
        return ("VAR",)
    if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)) and not isinstance(node.value, bool):
        return ("NUM",)
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, _UNARY):
        return ("UNARY", type(node.op).__name__, _tree(node.operand))
    if isinstance(node, ast.BinOp) and isinstance(node.op, _ALLOWED):
        return ("BIN", type(node.op).__name__, _tree(node.left), _tree(node.right))
    raise ValueError(f"unsupported expression node: {type(node).__name__}")


def _ops(node: ast.AST) -> Counter[str]:
    result: Counter[str] = Counter()
    for item in ast.walk(node):
        if isinstance(item, ast.BinOp) and isinstance(item.op, _ALLOWED):
            result[type(item.op).__name__] += 1
        elif isinstance(item, ast.UnaryOp) and isinstance(item.op, _UNARY):
            result[type(item.op).__name__] += 1
    return result


def _tokens(text: Any) -> set[str]:
    if not isinstance(text, str):
        return set()
    return {x.casefold() for x in re.findall(r"[a-zA-Z]{3,}|[\u4e00-\u9fff]{2,}", text)
            if x.casefold() not in {"value", "quantity", "same", "domain", "specific"}}


def _dimension(symbol: dict[str, Any]) -> tuple[tuple[str, float], ...] | None:
    value = symbol.get("dimension")
    if isinstance(value, dict):
        try:
            return tuple(sorted((str(k), float(v)) for k, v in value.items() if float(v) != 0))
        except (TypeError, ValueError):
            return None
    return None


def _compatible(a: dict[str, Any], b: dict[str, Any]) -> bool:
    da, db = _dimension(a), _dimension(b)
    if da is not None and db is not None:
        return da == db
    ua, ub = a.get("unit"), b.get("unit")
    return isinstance(ua, str) and isinstance(ub, str) and ua.strip().casefold() == ub.strip().casefold()


def _parse(record: dict[str, Any]) -> dict[str, Any]:
    expression = record.get("expression")
    if not isinstance(expression, str) or expression.count("=") != 1:
        raise ValueError("formula requires exactly one '='")
    left_text, right_text = (x.strip().replace("·", "*").replace("×", "*").replace("^", "**")
                             for x in expression.split("=", 1))
    left = ast.parse(left_text, mode="eval").body
    right = ast.parse(right_text, mode="eval").body
    left_tree, right_tree = _tree(left), _tree(right)
    symbols = record.get("symbols", [])
    if not isinstance(symbols, list):
        raise ValueError("symbols must be a list")
    by_name = {x.get("symbol"): x for x in symbols if isinstance(x, dict) and isinstance(x.get("symbol"), str)}
    names = sorted({x.id for x in list(ast.walk(left)) + list(ast.walk(right)) if isinstance(x, ast.Name)})
    missing = [name for name in names if name not in by_name]
    if missing:
        raise ValueError(f"missing symbol metadata: {', '.join(missing)}")
    return {
        "left": left_tree, "right": right_tree,
        "shape": (left_tree, right_tree),
        "operators": _ops(left) + _ops(right),
        "symbols": [by_name[name] for name in names],
        "names": names,
    }


def _jaccard(a: set[Any], b: set[Any]) -> float:
    return len(a & b) / len(a | b) if a or b else 0.0


def _operator_similarity(a: Counter[str], b: Counter[str]) -> float:
    keys = set(a) | set(b)
    if not keys:
        return 1.0
    intersection = sum(min(a[k], b[k]) for k in keys)
    union = sum(max(a[k], b[k]) for k in keys)
    return intersection / union if union else 1.0


def discover_knowledge_relations(records: list[dict[str, Any]], *,
                                 min_structure_similarity: float = 0.75,
                                 min_semantic_similarity: float = 0.25) -> dict[str, Any]:
    """Generate review-only analogies between cross-domain equations.

    It never merges records, infers causality, or upgrades knowledge status.
    """
    if not isinstance(records, list):
        raise ValueError("records must be a list")
    if not 0 < min_structure_similarity <= 1 or not 0 <= min_semantic_similarity <= 1:
        raise ValueError("similarity thresholds are outside their valid ranges")
    parsed, rejected = [], []
    seen: set[str] = set()
    for index, record in enumerate(records):
        if not isinstance(record, dict) or not isinstance(record.get("id"), str) or not record["id"].strip():
            rejected.append({"index": index, "reason": "record requires a non-empty id"})
            continue
        if record["id"] in seen:
            rejected.append({"id": record["id"], "reason": "duplicate record id"})
            continue
        seen.add(record["id"])
        if record.get("type", "formula") not in {"formula", "model"}:
            continue
        try:
            parsed.append((record, _parse(record)))
        except (ValueError, SyntaxError) as exc:
            rejected.append({"id": record["id"], "reason": str(exc)})
    relations = []
    for (ra, a), (rb, b) in combinations(parsed, 2):
        domains_a, domains_b = set(ra.get("domain", [])), set(rb.get("domain", []))
        if not domains_a or not domains_b or not domains_a.isdisjoint(domains_b):
            continue
        exact_shape = a["shape"] == b["shape"]
        structural = 1.0 if exact_shape else _operator_similarity(a["operators"], b["operators"])
        if structural < min_structure_similarity:
            continue
        symbol_matches = []
        for sa in a["symbols"]:
            for sb in b["symbols"]:
                ta, tb = _tokens(sa.get("meaning")), _tokens(sb.get("meaning"))
                semantic = _jaccard(ta, tb)
                if semantic < min_semantic_similarity or not _compatible(sa, sb):
                    continue
                symbol_matches.append({
                    "left_symbol": sa["symbol"], "right_symbol": sb["symbol"],
                    "semantic_similarity": round(semantic, 4),
                    "unit_or_dimension_match": True,
                })
        if not symbol_matches:
            continue
        symbol_matches.sort(key=lambda x: (-x["semantic_similarity"], x["left_symbol"], x["right_symbol"]))
        provenance = sorted({
            str(p.get("source_id")) for record in (ra, rb)
            for p in record.get("provenance", []) if isinstance(p, dict) and p.get("source_id")
        })
        relations.append({
            "relation_id": f"analogy:{ra['id']}:{rb['id']}",
            "left_record": ra["id"], "right_record": rb["id"],
            "left_domains": sorted(domains_a), "right_domains": sorted(domains_b),
            "relation": "candidate_structural_analogy",
            "status": "candidate",
            "structural_similarity": round(structural, 4),
            "exact_normalized_shape": exact_shape,
            "symbol_matches": symbol_matches,
            "source_refs": provenance,
            "assumptions": list(dict.fromkeys(list(ra.get("assumptions", [])) + list(rb.get("assumptions", [])))),
            "review_questions": [
                "Do the matched variables represent the same measurable quantity?",
                "Are units, boundary conditions and assumptions compatible?",
                "Does the analogy hold outside the observed examples?",
                "What counterexample would falsify the proposed relation?",
            ],
        })
    relations.sort(key=lambda x: (-x["structural_similarity"], x["left_record"], x["right_record"]))
    return {
        "status": "provisional" if relations else "no_candidate_found",
        "parsed_count": len(parsed),
        "rejected": rejected,
        "relation_count": len(relations),
        "relations": relations,
        "limitations": [
            "Operator-shape similarity is a structural analogy signal, not mathematical equivalence.",
            "Symbol matches require explicit semantic metadata and matching dimensions or exact unit labels.",
            "Unit conversion, parameter identifiability, boundary conditions and empirical transfer are not inferred.",
            "Candidate relations are not causal claims and never upgrade source knowledge status.",
            "Only a restricted arithmetic equation grammar is supported; unsupported notation is reported, not guessed.",
        ],
    }


def relations_to_graph_edges(report: dict[str, Any]) -> list[dict[str, Any]]:
    """Convert candidate relations to graph edges without mutating a knowledge graph."""
    edges = []
    for item in report.get("relations", []):
        edges.append({
            "id": item["relation_id"],
            "source": item["left_record"],
            "target": item["right_record"],
            "relation": "structurally_analogous",
            "status": "candidate",
            "confidence": item["structural_similarity"],
            "source_refs": item.get("source_refs", []),
            "assumptions": item.get("assumptions", []),
            "scope": {"kind": "structural_analogy", "symbol_matches": item["symbol_matches"]},
        })
    return edges
