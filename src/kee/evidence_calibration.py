"""Scoped source-performance calibration from independently adjudicated outcomes (M022)."""
from __future__ import annotations

from collections import defaultdict
from math import isfinite, sqrt
from typing import Any

VERSION = "0.22.0"
_VALID_OUTCOMES = {"correct", "incorrect"}


def _wilson(successes: int, total: int, z: float) -> tuple[float, float]:
    if total == 0:
        return 0.0, 1.0
    p = successes / total
    z2 = z * z
    denominator = 1.0 + z2 / total
    center = (p + z2 / (2.0 * total)) / denominator
    margin = z * sqrt((p * (1.0 - p) / total) + (z2 / (4.0 * total * total))) / denominator
    return max(0.0, center - margin), min(1.0, center + margin)


def calibrate_source_performance(
    adjudicated_records: list[dict[str, Any]],
    *,
    min_samples: int = 20,
    confidence_z: float = 1.96,
) -> dict[str, Any]:
    """Estimate scoped source performance; records must be independently adjudicated.

    Calibration is grouped by (source_id, domain, method). The conservative weight
    is the Wilson lower bound and is withheld until min_samples is met.
    """
    if not isinstance(adjudicated_records, list):
        raise ValueError("adjudicated_records must be a list")
    if isinstance(min_samples, bool) or not isinstance(min_samples, int) or min_samples < 1:
        raise ValueError("min_samples must be a positive integer")
    if isinstance(confidence_z, bool) or not isinstance(confidence_z, (int, float)) or not isfinite(confidence_z) or confidence_z <= 0:
        raise ValueError("confidence_z must be a finite positive number")

    seen: set[str] = set()
    groups: dict[tuple[str, str, str], list[bool]] = defaultdict(list)
    for index, record in enumerate(adjudicated_records):
        if not isinstance(record, dict):
            raise ValueError(f"adjudicated_records[{index}] must be an object")
        for key in ("adjudication_id", "source_id", "domain", "method", "outcome"):
            if not isinstance(record.get(key), str) or not record[key].strip():
                raise ValueError(f"adjudicated_records[{index}] requires non-empty {key}")
        aid = record["adjudication_id"]
        if aid in seen:
            raise ValueError(f"duplicate adjudication_id: {aid}")
        seen.add(aid)
        if record["outcome"] not in _VALID_OUTCOMES:
            raise ValueError(f"unsupported outcome at adjudicated_records[{index}]")
        key = (record["source_id"], record["domain"], record["method"])
        groups[key].append(record["outcome"] == "correct")

    results = []
    for (source_id, domain, method), outcomes in sorted(groups.items()):
        n = len(outcomes)
        successes = sum(outcomes)
        rate = successes / n
        lower, upper = _wilson(successes, n, float(confidence_z))
        calibrated = n >= min_samples
        results.append({
            "source_id": source_id,
            "domain": domain,
            "method": method,
            "sample_count": n,
            "correct_count": successes,
            "incorrect_count": n - successes,
            "observed_accuracy": round(rate, 6),
            "wilson_interval": {"lower": round(lower, 6), "upper": round(upper, 6)},
            "conservative_weight": round(lower, 6) if calibrated else None,
            "status": "calibrated_scoped_estimate" if calibrated else "insufficient_calibration_samples",
        })

    return {
        "status": "calibration_available" if any(x["conservative_weight"] is not None for x in results) else "insufficient_calibration_data",
        "groups": results,
        "policy": {"min_samples": min_samples, "confidence_z": float(confidence_z), "interval": "Wilson score interval"},
        "calibration_count": len(adjudicated_records),
        "limitations": [
            "Calibration records must be independently adjudicated and must not include the evidence being weighted.",
            "Estimates apply only to the exact source/domain/method group; they are not universal source-authority scores.",
            "The conservative weight is a Wilson lower confidence bound, not a probability that an individual claim is true.",
            "Small groups receive no weight; missing groups must remain uncalibrated rather than defaulting to zero or one.",
            "Selection bias, adjudicator disagreement, temporal drift and dependence between records are not corrected automatically.",
            "Calibration does not establish causality, truth, or verified knowledge and does not mutate evidence or the knowledge lifecycle.",
        ],
        "algorithm_version": VERSION,
    }
