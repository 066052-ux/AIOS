"""Lightweight, deterministic knowledge candidate retrieval."""
from __future__ import annotations

from dataclasses import dataclass
from importlib.resources import files
import json
import re
from typing import Any, Iterable


_STOP = {"the", "and", "for", "with", "from", "what", "how", "does", "into", "this", "that", "请", "帮我", "一下", "什么", "如何", "怎么", "进行", "关于"}


def _tokens(value: str) -> set[str]:
    words = set(re.findall(r"[a-zA-Z][a-zA-Z0-9_-]*|[0-9]+(?:\.[0-9]+)?", value.casefold()))
    words.update(x for x in re.findall(r"[\u4e00-\u9fff]{2,}", value) if x not in _STOP)
    return words - _STOP


@dataclass(frozen=True)
class Candidate:
    id: str
    type: str
    title: str
    expression: str
    domains: tuple[str, ...]
    keywords: tuple[str, ...]
    status: str
    assumptions: tuple[str, ...]
    validity: dict[str, Any]
    symbols: tuple[dict[str, str], ...]
    provenance: tuple[dict[str, str], ...]
    score: float
    matched_terms: tuple[str, ...]


class KnowledgeRegistry:
    """Loads a versioned local JSON catalog and ranks candidates without an LLM."""

    def __init__(self, records: list[dict[str, Any]]):
        self._records = records
        seen: set[str] = set()
        for item in records:
            if not isinstance(item, dict) or not item.get("id"):
                raise ValueError("Each registry record must be an object with an id")
            if item["id"] in seen:
                raise ValueError(f"Duplicate registry id: {item['id']}")
            seen.add(item["id"])
            if item.get("type") not in {"formula", "model"}:
                raise ValueError(f"Unsupported registry type for {item['id']}")
            if not item.get("expression") or not item.get("provenance"):
                raise ValueError(f"Registry record {item['id']} needs expression and provenance")

    @classmethod
    def default(cls) -> "KnowledgeRegistry":
        raw = files("kee").joinpath("data/knowledge_registry.json").read_text(encoding="utf-8")
        payload = json.loads(raw)
        return cls(payload["records"])

    @property
    def size(self) -> int:
        return len(self._records)

    def search(
        self,
        query: str,
        domains: Iterable[str] = (),
        types: Iterable[str] = ("formula", "model"),
        limit: int = 10,
        min_score: float = 0.0,
        include_provisional: bool = True,
    ) -> list[Candidate]:
        if not isinstance(query, str) or not query.strip():
            raise ValueError("query must be a non-empty string")
        if limit < 1:
            raise ValueError("limit must be >= 1")
        if not 0.0 <= min_score <= 1.0:
            raise ValueError("min_score must be between 0 and 1")

        query_terms = _tokens(query)
        domain_terms = {d.casefold().strip() for d in domains if isinstance(d, str) and d.strip()}
        allowed_types = set(types)
        ranked: list[Candidate] = []

        for item in self._records:
            if item["type"] not in allowed_types:
                continue
            status = item.get("status", "unknown")
            if status in {"deprecated", "conflicted", "unknown"}:
                continue
            if status == "provisional" and not include_provisional:
                continue

            record_domains = tuple(item.get("domain", []))
            record_domain_set = {d.casefold() for d in record_domains}
            domain_hits = domain_terms & record_domain_set
            domain_score = min(1.0, len(domain_hits) / max(1, len(domain_terms))) if domain_terms else 0.0

            keyword_phrases = [k.casefold() for k in item.get("keywords", [])]
            keyword_tokens = set().union(*(_tokens(k) for k in keyword_phrases)) if keyword_phrases else set()
            phrase_hits = {k for k in keyword_phrases if k and k in query.casefold()}
            token_hits = query_terms & keyword_tokens
            matched = phrase_hits | token_hits
            keyword_score = min(1.0, len(matched) / max(1, min(3, len(keyword_phrases))))

            # Domain context is strong evidence; lexical matching is a candidate signal only.
            score = (0.55 * domain_score + 0.45 * keyword_score) if domain_terms else keyword_score
            if score < min_score:
                continue

            ranked.append(Candidate(
                id=item["id"],
                type=item["type"],
                title=item["title"],
                expression=item["expression"],
                domains=record_domains,
                keywords=tuple(item.get("keywords", [])),
                status=status,
                assumptions=tuple(item.get("assumptions", [])),
                validity=item.get("validity", {}),
                symbols=tuple(item.get("symbols", [])),
                provenance=tuple(item.get("provenance", [])),
                score=round(score, 4),
                matched_terms=tuple(sorted(matched)),
            ))

        ranked.sort(key=lambda c: (-c.score, c.status != "verified", c.id))
        return ranked[:limit]
