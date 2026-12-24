"""Auditable knowledge graph with conservative, evidence-linked relations."""
from __future__ import annotations

from collections import deque
from dataclasses import asdict, dataclass
from typing import Any

NODE_TYPES = {"concept", "formula", "model", "variable", "evidence", "claim", "observation", "source"}
RELATIONS = {"uses_variable", "derived_from", "supports", "contradicts", "depends_on",
             "candidate_equivalent", "structurally_analogous", "applies_under", "refutes"}
STATUSES = {"candidate", "provisional", "verified", "conflicted", "refuted", "unknown"}


@dataclass(frozen=True)
class GraphReport:
    status: str
    nodes: tuple[dict[str, Any], ...]
    edges: tuple[dict[str, Any], ...]
    orphan_node_ids: tuple[str, ...]
    limitations: tuple[str, ...]


class KnowledgeGraph:
    """Validate explicit nodes/edges; never infer equivalence or causality from names."""

    def __init__(self, nodes: list[dict[str, Any]], edges: list[dict[str, Any]]) -> None:
        if not isinstance(nodes, list) or not isinstance(edges, list):
            raise ValueError("nodes and edges must be lists")
        self.nodes: dict[str, dict[str, Any]] = {}
        self.edges: dict[str, dict[str, Any]] = {}
        for index, node in enumerate(nodes):
            if not isinstance(node, dict):
                raise ValueError(f"node {index} must be an object")
            nid, ntype = node.get("id"), node.get("type")
            if not isinstance(nid, str) or not nid.strip():
                raise ValueError(f"node {index} requires a non-empty id")
            if nid in self.nodes:
                raise ValueError(f"duplicate node id: {nid}")
            if ntype not in NODE_TYPES:
                raise ValueError(f"unsupported node type: {ntype}")
            self.nodes[nid] = dict(node)
        for index, edge in enumerate(edges):
            if not isinstance(edge, dict):
                raise ValueError(f"edge {index} must be an object")
            eid, source, target = edge.get("id"), edge.get("source"), edge.get("target")
            relation, status = edge.get("relation"), edge.get("status", "candidate")
            if not isinstance(eid, str) or not eid.strip():
                raise ValueError(f"edge {index} requires a non-empty id")
            if eid in self.edges:
                raise ValueError(f"duplicate edge id: {eid}")
            if source not in self.nodes or target not in self.nodes:
                raise ValueError(f"edge {eid} references an unknown endpoint")
            if relation == "causes":
                raise ValueError("causes relation is unsupported; provide a separately validated causal design")
            if relation not in RELATIONS:
                raise ValueError(f"unsupported relation: {relation}")
            if status not in STATUSES:
                raise ValueError(f"unsupported edge status: {status}")
            confidence = edge.get("confidence")
            if confidence is not None and (isinstance(confidence, bool) or not isinstance(confidence, (int, float)) or not 0 <= confidence <= 1):
                raise ValueError(f"edge {eid} confidence must be between 0 and 1")
            evidence_ids = edge.get("evidence_ids", [])
            if not isinstance(evidence_ids, list) or any(not isinstance(x, str) for x in evidence_ids):
                raise ValueError(f"edge {eid} evidence_ids must be a list of strings")
            missing_evidence = [x for x in evidence_ids if x not in self.nodes or self.nodes[x]["type"] != "evidence"]
            if missing_evidence:
                raise ValueError(f"edge {eid} references missing/non-evidence nodes: {missing_evidence}")
            if relation == "candidate_equivalent" and status == "verified":
                raise ValueError("candidate_equivalent cannot be marked verified; use an explicit reviewed relation")
            normalized = dict(edge)
            normalized.setdefault("status", "candidate")
            normalized.setdefault("evidence_ids", [])
            normalized.setdefault("assumptions", [])
            normalized.setdefault("scope", None)
            normalized.setdefault("source_refs", [])
            self.edges[eid] = normalized

    def neighbors(self, node_id: str, *, relation: str | None = None, domain: str | None = None) -> list[dict[str, Any]]:
        if node_id not in self.nodes:
            raise ValueError(f"unknown node id: {node_id}")
        result = []
        for edge in self.edges.values():
            if relation and edge["relation"] != relation:
                continue
            if edge["source"] != node_id and edge["target"] != node_id:
                continue
            other = edge["target"] if edge["source"] == node_id else edge["source"]
            node = self.nodes[other]
            if domain and domain not in node.get("domains", []):
                continue
            result.append({"edge": edge, "node": node})
        return sorted(result, key=lambda x: (x["edge"]["id"], x["node"]["id"]))

    def conflicts(self) -> list[dict[str, Any]]:
        return [e for e in self.edges.values() if e["status"] in {"conflicted", "refuted"}
                or e["relation"] in {"contradicts", "refutes"}]

    def path(self, start: str, end: str) -> list[str] | None:
        if start not in self.nodes or end not in self.nodes:
            raise ValueError("path endpoints must exist")
        queue = deque([(start, [start])])
        visited = {start}
        adjacency: dict[str, set[str]] = {x: set() for x in self.nodes}
        for edge in self.edges.values():
            adjacency[edge["source"]].add(edge["target"])
            adjacency[edge["target"]].add(edge["source"])
        while queue:
            current, route = queue.popleft()
            if current == end:
                return route
            for nxt in sorted(adjacency[current]):
                if nxt not in visited:
                    visited.add(nxt)
                    queue.append((nxt, route + [nxt]))
        return None

    def report(self) -> GraphReport:
        connected = {x for e in self.edges.values() for x in (e["source"], e["target"])}
        connected.update(x for e in self.edges.values() for x in e.get("evidence_ids", []))
        orphans = tuple(sorted(set(self.nodes) - connected))
        return GraphReport(
            status="conflicted" if self.conflicts() else "provisional" if orphans or any(e["status"] != "verified" for e in self.edges.values()) else "reviewed",
            nodes=tuple(self.nodes[k] for k in sorted(self.nodes)),
            edges=tuple(self.edges[k] for k in sorted(self.edges)),
            orphan_node_ids=orphans,
            limitations=(
                "Graph structure records declared relationships; it does not prove that they are true.",
                "Shared names, lexical similarity and graph paths do not establish semantic equivalence or causality.",
                "Verified status is accepted only as supplied metadata; this module does not promote relations to verified.",
                "Confidence is descriptive metadata, not a calibrated probability.",
            ),
        )


def graph_to_dict(report: GraphReport) -> dict[str, Any]:
    return asdict(report)


def query_graph(payload: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise ValueError("graph query must be an object")
    graph = KnowledgeGraph(payload.get("nodes"), payload.get("edges"))
    action = payload.get("action", "report")
    if action == "neighbors":
        return {"results": graph.neighbors(payload.get("node_id"), relation=payload.get("relation"), domain=payload.get("domain"))}
    if action == "path":
        return {"path": graph.path(payload.get("start"), payload.get("end"))}
    if action == "conflicts":
        return {"results": graph.conflicts()}
    if action == "report":
        return graph_to_dict(graph.report())
    raise ValueError(f"unsupported graph action: {action}")
