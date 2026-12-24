"""Deterministic composition checks for explicitly connected domain models.

Composition is structural, not proof that the combined system is scientifically valid.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class CompositionReport:
    status: str
    model_order: tuple[str, ...]
    connections: tuple[dict[str, str], ...]
    shared_variables: tuple[dict[str, Any], ...]
    unresolved_variables: tuple[str, ...]
    dimension_conflicts: tuple[dict[str, Any], ...]
    assumptions: tuple[str, ...]
    limitations: tuple[str, ...]


def compose_models(models: list[dict[str, Any]], connections: list[dict[str, str]]) -> CompositionReport:
    """Validate a directed model graph using only explicitly declared ports/connections."""
    if not isinstance(models, list) or len(models) < 2:
        raise ValueError("at least two models are required")
    if not isinstance(connections, list):
        raise ValueError("connections must be a list")

    by_id: dict[str, dict[str, Any]] = {}
    for model in models:
        if not isinstance(model, dict) or not isinstance(model.get("id"), str) or not model["id"].strip():
            raise ValueError("each model requires a non-empty string id")
        mid = model["id"]
        if mid in by_id:
            raise ValueError(f"duplicate model id: {mid}")
        if not isinstance(model.get("inputs", []), list) or not isinstance(model.get("outputs", []), list):
            raise ValueError(f"model {mid} inputs and outputs must be lists")
        by_id[mid] = model

    normalized: list[dict[str, str]] = []
    conflicts: list[dict[str, Any]] = []
    unresolved: list[str] = []
    adjacency = {mid: set() for mid in by_id}
    indegree = {mid: 0 for mid in by_id}
    used_targets: set[tuple[str, str]] = set()

    def port(model_id: str, name: str, direction: str) -> dict[str, Any] | None:
        ports = by_id[model_id].get(direction, [])
        matches = [p for p in ports if isinstance(p, dict) and p.get("name") == name]
        if len(matches) != 1:
            return None
        return matches[0]

    for index, edge in enumerate(connections):
        if not isinstance(edge, dict):
            raise ValueError(f"connection {index} must be an object")
        required = ("from_model", "from_output", "to_model", "to_input")
        if any(not isinstance(edge.get(k), str) or not edge[k] for k in required):
            raise ValueError(f"connection {index} requires {', '.join(required)}")
        sm, sv, tm, tv = (edge[k] for k in required)
        if sm not in by_id or tm not in by_id:
            raise ValueError(f"connection {index} references an unknown model")
        source = port(sm, sv, "outputs")
        target = port(tm, tv, "inputs")
        if source is None:
            raise ValueError(f"unknown or ambiguous output port: {sm}.{sv}")
        if target is None:
            raise ValueError(f"unknown or ambiguous input port: {tm}.{tv}")
        if (tm, tv) in used_targets:
            raise ValueError(f"input port connected more than once: {tm}.{tv}")
        used_targets.add((tm, tv))
        sd, td = source.get("dimension"), target.get("dimension")
        if sd is None or td is None:
            unresolved.append(f"{sm}.{sv} -> {tm}.{tv}: dimension metadata missing")
        elif not isinstance(sd, dict) or not isinstance(td, dict):
            unresolved.append(f"{sm}.{sv} -> {tm}.{tv}: dimension metadata malformed")
        elif {k: v for k, v in sd.items() if v} != {k: v for k, v in td.items() if v}:
            conflicts.append({"connection": f"{sm}.{sv} -> {tm}.{tv}", "source_dimension": sd, "target_dimension": td})
        normalized.append({"from_model": sm, "from_output": sv, "to_model": tm, "to_input": tv})
        if tm not in adjacency[sm]:
            adjacency[sm].add(tm)
            indegree[tm] += 1

    # Kahn topological sort; any remaining node indicates a dependency cycle.
    queue = sorted(mid for mid, degree in indegree.items() if degree == 0)
    order: list[str] = []
    while queue:
        current = queue.pop(0)
        order.append(current)
        for nxt in sorted(adjacency[current]):
            indegree[nxt] -= 1
            if indegree[nxt] == 0:
                queue.append(nxt)
                queue.sort()
    if len(order) != len(by_id):
        raise ValueError("model dependency cycle detected")

    # Report semantically declared shared variable names, but never merge them automatically.
    occurrences: dict[str, list[str]] = {}
    for mid, model in by_id.items():
        for direction in ("inputs", "outputs"):
            for p in model.get(direction, []):
                if isinstance(p, dict) and isinstance(p.get("name"), str):
                    occurrences.setdefault(p["name"], []).append(f"{mid}.{direction}.{p['name']}")
    shared = tuple(
        {"name": name, "occurrences": tuple(sorted(items)), "merged": False}
        for name, items in sorted(occurrences.items()) if len(items) > 1
    )

    assumptions = tuple(sorted({str(a) for m in models for a in m.get("assumptions", [])}))
    status = "conflicted" if conflicts else "provisional" if unresolved else "structurally_consistent"
    limitations = (
        "Structural compatibility does not establish scientific validity or causal correctness.",
        "Connections are accepted only when explicitly declared; equal variable names are never merged automatically.",
        "Dimension equality is checked only when both connected ports provide dimension metadata.",
        "Model equations, parameter identifiability, boundary conditions and empirical fit are not validated by this module.",
    )
    return CompositionReport(status, tuple(order), tuple(normalized), shared,
                             tuple(sorted(unresolved)), tuple(conflicts), assumptions, limitations)


def report_to_dict(report: CompositionReport) -> dict[str, Any]:
    return {
        "status": report.status,
        "model_order": report.model_order,
        "connections": report.connections,
        "shared_variables": report.shared_variables,
        "unresolved_variables": report.unresolved_variables,
        "dimension_conflicts": report.dimension_conflicts,
        "assumptions": report.assumptions,
        "limitations": report.limitations,
    }
