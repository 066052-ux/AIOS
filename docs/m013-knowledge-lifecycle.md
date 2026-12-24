# M013 — Versioned Knowledge Lifecycle

## Scope

M013 adds an approval-gated lifecycle for formula/model catalog records. It does not replace the existing retrieval registry or silently mutate the bundled default catalog.

## Change protocol

A change follows:

`proposed → approved → applied`

or

`proposed → rejected`

Supported operations:
- `create`: add a new record without overwriting an existing ID.
- `update`: replace an existing record while preserving its ID.
- `deprecate`: mark an existing record deprecated.
- `restore`: restore the latest earlier non-deprecated snapshot.

Every proposal records its base catalog version, before-record hash, proposed payload, reason and source references. Apply requires approval, an explicit reviewer, the same base version and a matching before hash. This blocks stale writes.

## Versioning and rollback

Every applied change creates a new immutable-in-history snapshot. Rollback is restricted to the latest applied change and creates a new version containing the prior snapshot. The change/event history is retained; rollback does not erase history.

## Trust boundaries

- The lifecycle cannot create a verified record or promote a non-verified record to verified.
- Source quality is read only from explicit `source_quality` metadata.
- Freshness is unknown unless provenance supplies `source_date` or `revision`.
- Duplicate fingerprints are review candidates, not semantic equivalence.
- Snapshot and event storage are currently in-memory. Production persistence, concurrency control and authenticated reviewer identity must be supplied by the host.
- CLI and orchestrator integrations provide read-only audit reports. Stateful change sessions use the Python `KnowledgeLifecycle` API.

## Validation

Automated tests cover create/update/deprecate/restore, approval gates, duplicate IDs, stale version/hash rejection, verified-status promotion rejection, rollback, audit metadata and orchestrator reporting.
