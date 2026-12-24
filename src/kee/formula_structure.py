"""Safe formula parsing, canonical structure and conservative cross-domain matching."""
from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from typing import Any


_ALLOWED_BINOPS = (ast.Add, ast.Sub, ast.Mult, ast.Div, ast.Pow)
_ALLOWED_UNARY = (ast.UAdd, ast.USub)


@dataclass(frozen=True)
class FormulaStructure:
    status: str
    original: str
    canonical: str | None
    variables: tuple[dict[str, Any], ...]
    domains: tuple[str, ...]
    assumptions: tuple[str, ...]
    limitations: tuple[str, ...]


def _canonical_node(node: ast.AST) -> Any:
    if isinstance(node, ast.Name):
        return ("var", node.id)
    if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)) and not isinstance(node.value, bool):
        return ("num", node.value)
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, _ALLOWED_UNARY):
        return ("unary", type(node.op).__name__, _canonical_node(node.operand))
    if isinstance(node, ast.BinOp) and isinstance(node.op, _ALLOWED_BINOPS):
        left, right = _canonical_node(node.left), _canonical_node(node.right)
        op = type(node.op).__name__
        if isinstance(node.op, (ast.Add, ast.Mult)):
            left, right = sorted((left, right), key=repr)
        return ("binary", op, left, right)
    raise ValueError(f"unsupported expression element: {type(node).__name__}")


def _format_tree(tree: Any) -> str:
    if tree[0] == "var":
        return tree[1]
    if tree[0] == "num":
        return repr(tree[1])
    if tree[0] == "unary":
        return f"{tree[1]}({_format_tree(tree[2])})"
    if tree[0] == "binary":
        return f"{tree[1]}({_format_tree(tree[2])},{_format_tree(tree[3])})"
    raise ValueError("invalid canonical tree")


def parse_formula(record: dict[str, Any]) -> FormulaStructure:
    """Parse one explicit ASCII arithmetic equation; unsupported notation is UNKNOWN."""
    expression = record.get("expression")
    if not isinstance(expression, str) or expression.count("=") != 1:
        return FormulaStructure("unknown", str(expression), None, (), tuple(record.get("domain", [])),
                                tuple(record.get("assumptions", [])),
                                ("Exactly one '=' and a string expression are required.",))
    left_text, right_text = (x.strip().replace("·", "*").replace("×", "*").replace("^", "**")
                             for x in expression.split("=", 1))
    try:
        left_ast = ast.parse(left_text, mode="eval").body
        right_ast = ast.parse(right_text, mode="eval").body
        left, right = _canonical_node(left_ast), _canonical_node(right_ast)
    except (SyntaxError, ValueError) as exc:
        return FormulaStructure("unknown", expression, None, (), tuple(record.get("domain", [])),
                                tuple(record.get("assumptions", [])),
                                (f"Expression is outside the supported safe grammar: {exc}",))

    used = sorted({n.id for n in list(ast.walk(left_ast)) + list(ast.walk(right_ast)) if isinstance(n, ast.Name)})
    metadata = record.get("symbols", [])
    by_symbol = {item.get("symbol"): item for item in metadata if isinstance(item, dict)}
    missing = [name for name in used if name not in by_symbol]
    variables = tuple({
        "symbol": name,
        "meaning": by_symbol[name].get("meaning"),
        "unit": by_symbol[name].get("unit"),
        "dimension": by_symbol[name].get("dimension"),
    } for name in used if name in by_symbol)
    if missing:
        return FormulaStructure("unknown", expression, None, variables, tuple(record.get("domain", [])),
                                tuple(record.get("assumptions", [])),
                                (f"Missing metadata for symbols: {', '.join(missing)}",))
    canonical = f"EQ({_format_tree(left)},{_format_tree(right)})"
    return FormulaStructure("parsed", expression, canonical, variables, tuple(record.get("domain", [])),
                            tuple(record.get("assumptions", [])),
                            ("Canonicalization is syntactic; it does not prove algebraic equivalence or scientific validity.",))


def _meaning_tokens(value: Any) -> set[str]:
    if not isinstance(value, str):
        return set()
    return {x.casefold() for x in re.findall(r"[a-zA-Z]{3,}|[\u4e00-\u9fff]{2,}", value)
            if x.casefold() not in {"same", "domain", "specific", "quantity", "value"}}


def _compatible_units(a: dict[str, Any], b: dict[str, Any]) -> bool:
    da, db = a.get("dimension"), b.get("dimension")
    if isinstance(da, dict) and isinstance(db, dict):
        return {k: v for k, v in da.items() if v} == {k: v for k, v in db.items() if v}
    ua, ub = a.get("unit"), b.get("unit")
    return isinstance(ua, str) and isinstance(ub, str) and ua.strip().casefold() == ub.strip().casefold() and ua not in {"domain-specific", "same as y", "y-unit/x-unit"}


def discover_cross_domain_links(records: list[dict[str, Any]], min_similarity: float = 0.5) -> dict[str, Any]:
    """Find conservative semantic/unit-compatible symbol pairs across distinct domains."""
    if not isinstance(records, list):
        raise ValueError("records must be a list")
    if not 0 < min_similarity <= 1:
        raise ValueError("min_similarity must be in (0, 1]")
    parsed = [(record, parse_formula(record)) for record in records]
    links: list[dict[str, Any]] = []
    for i, (ra, fa) in enumerate(parsed):
        if fa.status != "parsed":
            continue
        for rb, fb in parsed[i + 1:]:
            if fb.status != "parsed" or not set(fa.domains).isdisjoint(fb.domains):
                continue
            for va in fa.variables:
                for vb in fb.variables:
                    ta, tb = _meaning_tokens(va.get("meaning")), _meaning_tokens(vb.get("meaning"))
                    if not ta or not tb:
                        continue
                    similarity = len(ta & tb) / len(ta | tb)
                    if similarity >= min_similarity and _compatible_units(va, vb):
                        links.append({
                            "left_record": ra.get("id"),
                            "left_symbol": va["symbol"],
                            "right_record": rb.get("id"),
                            "right_symbol": vb["symbol"],
                            "semantic_similarity": round(similarity, 4),
                            "unit_compatibility": "matched",
                            "status": "candidate",
                            "reason": "Meaning-token overlap and explicit unit/dimension compatibility; human/domain validation required.",
                        })
    return {
        "status": "provisional" if links else "no_candidate_found",
        "parsed_count": sum(1 for _, item in parsed if item.status == "parsed"),
        "unparsed": [{"id": record.get("id"), "reason": item.limitations[0]}
                     for record, item in parsed if item.status != "parsed"],
        "links": links,
        "limitations": [
            "Lexical similarity is a candidate-generation signal, not proof that two variables are semantically identical.",
            "Unit labels are not converted; absent dimension metadata requires exact unit-string equality.",
            "Only ASCII identifiers and a restricted arithmetic grammar are supported.",
            "No causal, algebraic-equivalence, or empirical-validity claim is made.",
        ],
    }
