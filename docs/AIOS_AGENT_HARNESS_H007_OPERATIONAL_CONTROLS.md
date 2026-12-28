# AIOS Agent Harness H007 — Operational Controls

**Status:** Implemented as bounded in-process operational controls and acceptance helpers.  
**Depends on:** H001-H006.

## Delivered

- Bounded metric allowlist and low-cardinality label policy with a capped in-memory recorder.
- ReadinessGate with required-component health probes and fail-closed handling for missing or failed probes.
- RetentionPolicy and RetentionPlanner that classify KEEP, EXPIRED, and LEGAL_HOLD records.
- AuditReviewer for approval event sequence, binding digest, state transition, event ID, timestamp, and version integrity.
- OperationalAcceptanceSuite for sequential, isolated failure-injection cases with sanitized outcomes.
- Tests for metrics, readiness, retention, audit tampering, and failure-injection acceptance.

## Operational boundaries

1. Metrics use bounded names and labels; user IDs, task IDs, customer IDs, raw queries, and content are not valid metric labels.
2. InMemoryMetricRecorder is process-local and bounded; it is not a production telemetry backend.
3. ReadinessGate only probes injected dependencies. It does not repair, restart, or schedule them.
4. RetentionPlanner only classifies records. It never deletes, archives, or mutates data.
5. Legal holds override expiry classification.
6. AuditReviewer checks internal consistency of supplied approval events. It cannot prove an external storage system is immutable or complete.
7. OperationalAcceptanceSuite must use isolated fake adapters/stores. It runs sequentially and never performs real external side effects by design.
8. No scheduler, daemon, background worker, distributed coordinator, or automatic retention job is introduced.

## Production integration requirements

- Replace in-memory metrics and approval/checkpoint stores with durable backends before production.
- Export metrics through a controlled telemetry adapter with cardinality limits.
- Connect readiness probes to actual dependency health endpoints.
- Enforce retention and legal-hold policies in a durable data layer with audit trails.
- Store audit events in append-only or tamper-evident infrastructure and review them periodically.
- Run failure-injection scenarios against isolated test environments before release.

## Validation

Run:

```bash
python -m pip install -e ".[dev]"
pytest -q tests/test_agent_harness_h001.py tests/test_agent_harness_h002.py tests/test_agent_harness_h003.py tests/test_agent_harness_h004.py tests/test_agent_harness_h005.py tests/test_agent_harness_h006.py tests/test_agent_harness_h007.py
```

Full-repository GitHub Actions CI is required before acceptance.
