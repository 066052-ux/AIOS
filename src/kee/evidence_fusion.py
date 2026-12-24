"""Interval-aware evidence aggregation and sensitivity diagnostics (M023)."""
from __future__ import annotations

from hashlib import sha256
import json
from math import isfinite
from typing import Any

VERSION = "0.23.0"
_STANCES = {"supports", "refutes", "neutral"}


def _interval(record: dict[str, Any], key: str) -> tuple[float, float]:
    low_key, high_key = f"{key}_low", f"{key}_high"
    low = record.get(low_key, record.get(key, 1.0))
    high = record.get(high_key, record.get(key, 1.0))
    for value in (low, high):
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not isfinite(value) or not 0 <= value <= 1:
            raise ValueError(f"{key} interval values must be finite numbers between 0 and 1")
    if low > high:
        raise ValueError(f"{key}_low cannot exceed {key}_high")
    return float(low), float(high)


def _digest(value: Any) -> str:
    raw = json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    return sha256(raw.encode("utf-8")).hexdigest()


def _aggregate(records: list[dict[str, Any]]) -> dict[str, Any]:
    grouped: dict[tuple[str, str], tuple[float, float]] = {}
    for item in records:
        if item["stance"] == "neutral":
            continue
        group = item.get("independence_group") or item["source_id"]
        key = (group, item["stance"])
        ql, qh = _interval(item, "quality")
        dl, dh = _interval(item, "directness")
        wl, wh = _interval(item, "calibration_weight")
        low, high = ql * dl * wl, qh * dh * wh
        previous = grouped.get(key, (0.0, 0.0))
        grouped[key] = (max(previous[0], low), max(previous[1], high))
    support_low = sum(v[0] for (g, s), v in grouped.items() if s == "supports")
    support_high = sum(v[1] for (g, s), v in grouped.items() if s == "supports")
    refute_low = sum(v[0] for (g, s), v in grouped.items() if s == "refutes")
    refute_high = sum(v[1] for (g, s), v in grouped.items() if s == "refutes")
    if support_low == support_high == refute_low == refute_high == 0:
        status = "unknown"
    elif support_low > refute_high:
        status = "support_dominant_within_declared_intervals"
    elif refute_low > support_high:
        status = "refute_dominant_within_declared_intervals"
    elif support_low > 0 and refute_low > 0:
        status = "conflicted_or_overlapping_intervals"
    else:
        status = "sensitivity_unstable"
    return {
        "status": status,
        "support_interval": {"lower": round(support_low, 6), "upper": round(support_high, 6)},
        "refute_interval": {"lower": round(refute_low, 6), "upper": round(refute_high, 6)},
        "independence_group_count": len({g for g, _ in grouped}),
    }


def analyze_evidence_fusion(
    claims: list[dict[str, str]],
    evidence: list[dict[str, Any]],
) -> dict[str, Any]:
    """Aggregate explicit evidence intervals and test leave-one-group-out sensitivity.

    Intervals are caller-declared bounds, not calibrated probability intervals.
    """
    if not isinstance(claims, list) or not isinstance(evidence, list):
        raise ValueError("claims and evidence must be lists")
    claim_map: dict[str, str] = {}
    for i, claim in enumerate(claims):
        if not isinstance(claim, dict) or not isinstance(claim.get("claim_id"), str) or not claim["claim_id"].strip() or not isinstance(claim.get("text"), str) or not claim["text"].strip():
            raise ValueError(f"claims[{i}] requires non-empty claim_id and text")
        if claim["claim_id"] in claim_map:
            raise ValueError(f"duplicate claim_id: {claim['claim_id']}")
        claim_map[claim["claim_id"]] = claim["text"]

    seen: set[str] = set()
    normalized: list[dict[str, Any]] = []
    for i, item in enumerate(evidence):
        if not isinstance(item, dict):
            raise ValueError(f"evidence[{i}] must be an object")
        for key in ("evidence_id", "claim_id", "source_id", "stance"):
            if not isinstance(item.get(key), str) or not item[key].strip():
                raise ValueError(f"evidence[{i}] requires non-empty {key}")
        if item["evidence_id"] in seen:
            raise ValueError(f"duplicate evidence_id: {item['evidence_id']}")
        seen.add(item["evidence_id"])
        if item["claim_id"] not in claim_map:
            raise ValueError(f"evidence references unknown claim_id: {item['claim_id']}")
        if item["stance"] not in _STANCES:
            raise ValueError(f"unsupported stance at evidence[{i}]")
        for field in ("quality", "directness", "calibration_weight"):
            _interval(item, field)
        normalized.append(dict(item))

    assessments = []
    for claim_id, claim_text in claim_map.items():
        items = [x for x in normalized if x["claim_id"] == claim_id]
        base = _aggregate(items)
        groups = sorted({x.get("independence_group") or x["source_id"] for x in items})
        leave_one_out = []
        for group in groups:
            reduced = [x for x in items if (x.get("independence_group") or x["source_id"]) != group]
            result = _aggregate(reduced)
            leave_one_out.append({"excluded_independence_group": group, "status": result["status"]})
        changed = any(x["status"] != base["status"] for x in leave_one_out)
        assessments.append({
            "claim_id": claim_id,
            "text": claim_text,
            **base,
            "leave_one_group_out": leave_one_out,
            "single_group_sensitive": changed,
            "evidence_ids": [x["evidence_id"] for x in items],
        })

    payload = {"claims": claim_map, "evidence": normalized, "algorithm_version": VERSION}
    return {
        "status": "assessed_with_sensitivity" if assessments else "unknown",
        "assessments": assessments,
        "input_sha256": _digest(payload),
        "algorithm_version": VERSION,
        "limitations": [
            "Quality, directness and calibration intervals are caller-declared bounds, not probabilities or statistical confidence intervals.",
            "The strongest item per declared independence group and stance is retained; incorrect group declarations can distort aggregation.",
            "Leave-one-group-out analysis measures dependence on declared groups, not causal influence or source truth.",
            "Calibration intervals must be independently justified and scoped to the matching source, domain and method before being supplied.",
            "Overlapping support/refute intervals remain conflicted or sensitivity-unstable; this module does not resolve disputes or infer causality.",
            "No result is promoted to verified knowledge and no lifecycle record is mutated.",
        ],
    }
