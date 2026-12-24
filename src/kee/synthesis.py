"""Deterministic, provenance-aware evidence synthesis with conflict preservation."""
from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Iterable


@dataclass(frozen=True)
class Evidence:
    evidence_id: str
    source_id: str
    claim_id: str
    stance: str
    quality: float = 0.7
    directness: float = 0.7
    independence_group: str | None = None
    evidence_type: str = "unknown"
    summary: str = ""

    def __post_init__(self) -> None:
        if not self.evidence_id.strip() or not self.source_id.strip() or not self.claim_id.strip():
            raise ValueError("evidence_id, source_id and claim_id must be non-empty")
        if self.stance not in {"supports", "refutes", "neutral"}:
            raise ValueError("stance must be supports, refutes or neutral")
        if not 0.0 <= self.quality <= 1.0 or not 0.0 <= self.directness <= 1.0:
            raise ValueError("quality and directness must be between 0 and 1")
        if self.evidence_type not in {"unknown", "observational", "experimental", "causal"}:
            raise ValueError("unsupported evidence_type")


@dataclass(frozen=True)
class Claim:
    claim_id: str
    text: str


@dataclass(frozen=True)
class ClaimAssessment:
    claim_id: str
    text: str
    status: str
    support_score: float
    refute_score: float
    confidence: float | None
    evidence_ids: tuple[str, ...]
    source_ids: tuple[str, ...]
    limitations: tuple[str, ...]


@dataclass(frozen=True)
class SynthesisReport:
    status: str
    assessments: tuple[ClaimAssessment, ...]
    duplicate_evidence_ids: tuple[str, ...]
    limitations: tuple[str, ...]


def _independent_scores(items: list[Evidence]) -> tuple[float, float]:
    """Count at most the strongest item per independence group and stance."""
    best: dict[tuple[str, str], float] = {}
    for item in items:
        if item.stance == "neutral":
            continue
        group = item.independence_group or item.source_id
        key = (group, item.stance)
        weight = item.quality * item.directness
        best[key] = max(best.get(key, 0.0), weight)
    support = sum(v for (g, s), v in best.items() if s == "supports")
    refute = sum(v for (g, s), v in best.items() if s == "refutes")
    return round(support, 4), round(refute, 4)


def synthesize(claims: Iterable[Claim], evidence: Iterable[Evidence]) -> SynthesisReport:
    """Assess explicit claim/evidence links; does not infer truth from prose."""
    claim_list = list(claims)
    evidence_list = list(evidence)
    claim_map: dict[str, Claim] = {}
    for claim in claim_list:
        if not claim.claim_id.strip() or not claim.text.strip():
            raise ValueError("claims require non-empty claim_id and text")
        if claim.claim_id in claim_map:
            raise ValueError(f"duplicate claim_id: {claim.claim_id}")
        claim_map[claim.claim_id] = claim

    seen: set[str] = set()
    duplicates: list[str] = []
    unique: list[Evidence] = []
    for item in evidence_list:
        if item.claim_id not in claim_map:
            raise ValueError(f"evidence references unknown claim_id: {item.claim_id}")
        if item.evidence_id in seen:
            duplicates.append(item.evidence_id)
            continue
        seen.add(item.evidence_id)
        unique.append(item)

    assessments: list[ClaimAssessment] = []
    for claim in claim_list:
        items = [x for x in unique if x.claim_id == claim.claim_id]
        support, refute = _independent_scores(items)
        total = support + refute
        if not items or total == 0:
            status, confidence = "unknown", None
        elif support > 0 and refute > 0:
            status, confidence = "conflicted", round(support / total, 4)
        elif support > 0:
            status, confidence = "provisional", round(support / total, 4)
        else:
            status, confidence = "provisional", round(support / total, 4)
        limits = []
        if not items:
            limits.append("No linked evidence was supplied.")
        if any(x.evidence_type == "observational" for x in items) and not any(x.evidence_type in {"experimental", "causal"} for x in items):
            limits.append("Observational evidence alone does not establish causation.")
        if any(x.evidence_type == "unknown" for x in items):
            limits.append("Some evidence has an unspecified evidence type.")
        assessments.append(ClaimAssessment(
            claim_id=claim.claim_id, text=claim.text, status=status,
            support_score=support, refute_score=refute, confidence=confidence,
            evidence_ids=tuple(x.evidence_id for x in items),
            source_ids=tuple(dict.fromkeys(x.source_id for x in items)),
            limitations=tuple(limits),
        ))

    overall = "conflicted" if any(x.status == "conflicted" for x in assessments) else (
        "unknown" if all(x.status == "unknown" for x in assessments) else "assessed"
    )
    return SynthesisReport(
        status=overall, assessments=tuple(assessments),
        duplicate_evidence_ids=tuple(duplicates),
        limitations=(
            "Scores are transparent evidence-weight summaries, not probabilities that a claim is true.",
            "Evidence independence is approximated by independence_group or source_id; source relationships require human curation.",
            "Correlation and observational evidence are not sufficient to establish causality.",
            "A provisional assessment is not equivalent to verified knowledge.",
        ),
    )


def report_to_dict(report: SynthesisReport) -> dict:
    return asdict(report)
