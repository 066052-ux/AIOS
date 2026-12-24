"""Evidence quality, provenance completeness and source-independence audit (M020)."""
from __future__ import annotations

from hashlib import sha256
import json
from typing import Any

VERSION = "0.20.0"
_REQUIRED = ("evidence_id", "claim_id", "source_id", "stance")


def _hash(records: list[dict[str, Any]]) -> str:
    raw = json.dumps(records, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    return sha256(raw.encode("utf-8")).hexdigest()


def assess_evidence_quality(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Audit metadata and duplication; never infer truth from a quality score."""
    if not isinstance(records, list):
        raise ValueError("records must be a list")
    if not records:
        return {
            "status": "insufficient_evidence", "record_count": 0, "unique_source_count": 0,
            "independence_group_count": 0, "duplicate_evidence_ids": [],
            "record_assessments": [], "limitations": [
                "No evidence records were supplied; no claim can be assessed."
            ], "input_sha256": _hash([]), "algorithm_version": VERSION,
        }
    seen: set[str] = set()
    duplicates: list[str] = []
    assessments: list[dict[str, Any]] = []
    source_ids: set[str] = set()
    groups: set[str] = set()
    missing_total = 0
    for index, record in enumerate(records):
        if not isinstance(record, dict):
            raise ValueError(f"record {index} must be an object")
        for key in _REQUIRED:
            if not isinstance(record.get(key), str) or not record[key].strip():
                raise ValueError(f"record {index} requires non-empty {key}")
        if record["stance"] not in {"supports", "refutes", "neutral"}:
            raise ValueError(f"record {index} has unsupported stance")
        eid = record["evidence_id"]
        duplicate = eid in seen
        if duplicate:
            duplicates.append(eid)
        seen.add(eid)
        source_ids.add(record["source_id"])
        group = record.get("independence_group") or record["source_id"]
        if not isinstance(group, str) or not group.strip():
            raise ValueError(f"record {index} independence_group must be a non-empty string")
        groups.add(group)
        missing = [key for key in ("source_url", "publication_date", "method", "evidence_type", "limitations") if record.get(key) in (None, "", [])]
        missing_total += len(missing)
        quality = record.get("quality")
        directness = record.get("directness")
        for key, value in (("quality", quality), ("directness", directness)):
            if value is not None and (isinstance(value, bool) or not isinstance(value, (int, float)) or not 0 <= value <= 1):
                raise ValueError(f"record {index} {key} must be between 0 and 1")
        if duplicate:
            status = "duplicate"
        elif missing:
            status = "metadata_incomplete"
        elif record.get("evidence_type") == "observational" and record.get("causal_claim") is True:
            status = "causal_overreach_risk"
        else:
            status = "metadata_complete_requires_review"
        assessments.append({
            "evidence_id": eid, "claim_id": record["claim_id"], "source_id": record["source_id"],
            "independence_group": group, "status": status, "missing_metadata": missing,
            "quality": quality, "directness": directness,
        })
    unique_count = len(seen)
    unique_assessments = [x for x in assessments if x["status"] != "duplicate"]
    if not unique_count:
        status = "insufficient_evidence"
    elif duplicates or missing_total or any(x["status"] == "causal_overreach_risk" for x in assessments):
        status = "quality_warnings"
    else:
        status = "metadata_audited_not_verified"
    return {
        "status": status, "record_count": len(records), "unique_evidence_count": unique_count,
        "unique_source_count": len(source_ids), "independence_group_count": len(groups),
        "duplicate_evidence_ids": duplicates, "record_assessments": assessments,
        "independence_note": "Source counts and independence groups are metadata-based; shared ownership, copied datasets and citation chains require external curation.",
        "limitations": [
            "Metadata completeness is not evidence validity, source authority or truth.",
            "Quality and directness values are caller-supplied and are not independently calibrated.",
            "Publication dates are recorded but freshness depends on the domain and must be judged by reviewers.",
            "Source independence is not inferred from distinct source IDs.",
            "Observational evidence does not establish causation.",
            "No claim is promoted to verified by this audit.",
        ],
        "input_sha256": _hash(records), "algorithm_version": VERSION,
    }
