"""Indexed, deterministic retrieval over a versioned local knowledge catalog."""
from __future__ import annotations

from dataclasses import asdict, dataclass
from hashlib import sha256
from importlib.resources import files
import json
import re
from typing import Any, Iterable

_STOP = {"the", "and", "for", "with", "from", "what", "how", "does", "into", "this", "that", "请", "帮我", "一下", "什么", "如何", "怎么", "进行", "关于"}


def _tokens(value: str) -> set[str]:
    words = set(re.findall(r"[a-zA-Z][a-zA-Z0-9_-]*|[0-9]+(?:\.[0-9]+)?", value.casefold()))
    words.update(x for x in re.findall(r"[\u4e00-\u9fff]{2,}", value) if x not in _STOP)
    return words - _STOP


def _fingerprint(item: dict[str, Any]) -> str:
    canonical = {"type": item.get("type"), "expression": re.sub(r"\s+", "", str(item.get("expression", ""))).casefold(),
                 "domains": sorted(str(x).casefold() for x in item.get("domain", []))}
    return sha256(json.dumps(canonical, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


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


@dataclass(frozen=True)
class RetrievalReport:
    catalog_version: str
    catalog_size: int
    query_terms: tuple[str, ...]
    candidate_count: int
    returned_count: int
    results: tuple[Candidate, ...]
    limitations: tuple[str, ...]


class KnowledgeRegistry:
    """Immutable-in-memory catalog snapshot with precomputed inverted indexes."""

    def __init__(self, records: list[dict[str, Any]], version: str = "unversioned"):
        self._records = tuple(records)
        self.version = version
        seen: set[str] = set()
        self._by_id: dict[str, dict[str, Any]] = {}
        self._tokens_by_id: dict[str, set[str]] = {}
        self._title_tokens_by_id: dict[str, set[str]] = {}
        self._keyword_phrases_by_id: dict[str, tuple[str, ...]] = {}
        self._domain_sets_by_id: dict[str, set[str]] = {}
        self._inverted: dict[str, set[str]] = {}
        fingerprints: dict[str, list[str]] = {}
        for item in self._records:
            if not isinstance(item, dict) or not item.get("id"):
                raise ValueError("Each registry record must be an object with an id")
            if item["id"] in seen:
                raise ValueError(f"Duplicate registry id: {item['id']}")
            seen.add(item["id"])
            if item.get("type") not in {"formula", "model"}:
                raise ValueError(f"Unsupported registry type for {item['id']}")
            if not item.get("expression") or not item.get("provenance"):
                raise ValueError(f"Registry record {item['id']} needs expression and provenance")
            rid = item["id"]
            self._by_id[rid] = item
            phrases = tuple(str(k).casefold() for k in item.get("keywords", []))
            title_tokens = _tokens(str(item.get("title", "")))
            keyword_tokens = set().union(*(_tokens(k) for k in phrases)) if phrases else set()
            all_tokens = title_tokens | keyword_tokens | _tokens(str(item.get("expression", "")))
            self._tokens_by_id[rid] = all_tokens
            self._title_tokens_by_id[rid] = title_tokens
            self._keyword_phrases_by_id[rid] = phrases
            self._domain_sets_by_id[rid] = {str(d).casefold() for d in item.get("domain", [])}
            for token in all_tokens:
                self._inverted.setdefault(token, set()).add(rid)
            fingerprints.setdefault(_fingerprint(item), []).append(rid)
        self._duplicate_groups = tuple(tuple(sorted(ids)) for ids in fingerprints.values() if len(ids) > 1)

    @classmethod
    def default(cls) -> "KnowledgeRegistry":
        payload = json.loads(files("kee").joinpath("data/knowledge_registry.json").read_text(encoding="utf-8"))
        return cls(payload["records"], version=str(payload.get("registry_version", "unversioned")))

    @property
    def size(self) -> int:
        return len(self._records)

    def audit(self) -> dict[str, Any]:
        statuses: dict[str, int] = {}
        for item in self._records:
            status = str(item.get("status", "unknown"))
            statuses[status] = statuses.get(status, 0) + 1
        return {"catalog_version": self.version, "record_count": self.size,
                "status_counts": dict(sorted(statuses.items())),
                "duplicate_fingerprint_groups": [list(group) for group in self._duplicate_groups],
                "records_missing_optional_metadata": [item["id"] for item in self._records
                    if not item.get("domain") or not item.get("keywords") or not item.get("validity")],
                "limitations": ["Fingerprint matches are review candidates, not proof of interchangeability.",
                    "Source freshness cannot be assessed without source date or revision metadata.",
                    "Catalog integrity checks do not verify scientific correctness."]}

    def search(self, query: str, domains: Iterable[str] = (), types: Iterable[str] = ("formula", "model"),
               limit: int = 10, min_score: float = 0.0, include_provisional: bool = True) -> list[Candidate]:
        return list(self.search_report(query, domains, types, limit, min_score, include_provisional).results)

    def search_report(self, query: str, domains: Iterable[str] = (), types: Iterable[str] = ("formula", "model"),
                      limit: int = 10, min_score: float = 0.0, include_provisional: bool = True) -> RetrievalReport:
        if not isinstance(query, str) or not query.strip():
            raise ValueError("query must be a non-empty string")
        if not isinstance(limit, int) or isinstance(limit, bool) or limit < 1:
            raise ValueError("limit must be >= 1")
        if not isinstance(min_score, (int, float)) or not 0.0 <= min_score <= 1.0:
            raise ValueError("min_score must be between 0 and 1")
        query_terms = _tokens(query)
        domain_terms = {d.casefold().strip() for d in domains if isinstance(d, str) and d.strip()}
        allowed_types = set(types)
        if not allowed_types.issubset({"formula", "model"}):
            raise ValueError("types may contain only formula and model")
        candidate_ids = set().union(*(self._inverted.get(term, set()) for term in query_terms)) if query_terms else set()
        if domain_terms and not candidate_ids:
            candidate_ids = set(self._by_id)
        ranked: list[Candidate] = []
        for rid in candidate_ids:
            item = self._by_id[rid]
            if item["type"] not in allowed_types:
                continue
            status = item.get("status", "unknown")
            if status in {"deprecated", "conflicted", "unknown"} or (status == "provisional" and not include_provisional):
                continue
            record_domains = tuple(item.get("domain", []))
            domain_hits = domain_terms & self._domain_sets_by_id[rid]
            domain_score = min(1.0, len(domain_hits) / max(1, len(domain_terms))) if domain_terms else 0.0
            phrases = self._keyword_phrases_by_id[rid]
            phrase_hits = {phrase for phrase in phrases if phrase and phrase in query.casefold()}
            token_hits = query_terms & self._tokens_by_id[rid]
            title_hits = query_terms & self._title_tokens_by_id[rid]
            matched = phrase_hits | token_hits | title_hits
            keyword_score = min(1.0, (len(phrase_hits) + 0.65 * len(token_hits) + 0.5 * len(title_hits)) /
                                max(1, min(3, len(phrases))))
            score = 0.55 * domain_score + 0.45 * keyword_score if domain_terms else keyword_score
            if score < min_score:
                continue
            ranked.append(Candidate(rid, item["type"], item["title"], item["expression"], record_domains,
                tuple(item.get("keywords", [])), status, tuple(item.get("assumptions", [])),
                item.get("validity", {}), tuple(item.get("symbols", [])), tuple(item.get("provenance", [])),
                round(min(1.0, score), 4), tuple(sorted(matched | domain_hits))))
        ranked.sort(key=lambda c: (-c.score, c.status != "verified", c.id))
        results = tuple(ranked[:limit])
        return RetrievalReport(self.version, self.size, tuple(sorted(query_terms)), len(ranked), len(results), results,
            ("Lexical/domain scores are ranking signals, not relevance probabilities.",
             "The inverted index is lexical; no semantic embedding search is performed.",
             "Retrieval does not validate scientific correctness or applicability.",
             "Source freshness is unknown unless provenance includes maintained date metadata."))


def retrieval_report_to_dict(report: RetrievalReport) -> dict[str, Any]:
    return asdict(report)
