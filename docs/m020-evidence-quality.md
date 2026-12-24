# M020 — Evidence quality and provenance audit

## API
`assess_evidence_quality(records)` accepts explicit evidence records with evidence/claim/source IDs and stance. It audits optional provenance fields: source URL, publication date, method, evidence type and limitations. It also reports duplicate IDs, caller-declared independence groups and metadata completeness.

## Statuses
- `insufficient_evidence`: no records.
- `quality_warnings`: missing metadata, duplicate evidence IDs or observational evidence attached to an explicitly causal claim.
- `metadata_audited_not_verified`: required metadata fields are present; this does not establish truth or source authority.

## Constraints
Quality/directness scores are caller-supplied, not calibrated probabilities. Distinct source IDs do not prove independence. Freshness is domain-specific. The module never promotes claims to verified and does not replace source review.
