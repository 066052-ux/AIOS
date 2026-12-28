# AIOS Agent Harness H007 — Operational Controls

**Status:** Implemented as bounded in-process operational controls and acceptance helpers.  
**Depends on:** H001-H006.

## Delivered

- Bounded metric-name allowlist and finite per-label value allowlists to enforce low cardinality, with a capped in-memory recorder.
- ReadinessGate with required-component health probes and fail-closed handling for missing or failed probes.
- RetentionPolicy and RetentionPlanner that classify KEEP, EXPIRED, and LEGAL_HOLD records.
- AuditReviewer for approval event sequence, binding digest, state transition, event ID, timestamp, and version integrity.
- OperationalAcceptanceSuite for sequential, isolated failure-injection cases with sanitized outcomes, a maximum case count, and a per-case elapsed-time ceiling.
- Cross-layer governed end-to-end acceptance covering H003 tool invocation, H004 approval consumption/audit, H005 KEE context, H006 evaluation, and H007 readiness/telemetry/retention.
- Tests for metrics, readiness, retention, audit tampering, and failure-injection acceptance.

## Operational boundaries

1. Metrics use bounded names, keys, and finite value allowlists; user IDs, task IDs, customer IDs, raw queries, and content cannot be smuggled into otherwise approved label keys.
2. InMemoryMetricRecorder is process-local and bounded; it is not a production telemetry backend.
3. ReadinessGate only probes injected dependencies. It does not repair, restart, or schedule them.
4. RetentionPlanner only classifies records. It never deletes, archives, or mutates data.
5. Legal holds override expiry classification.
6. AuditReviewer checks internal consistency of supplied approval events. It cannot prove an external storage system is immutable or complete.
7. OperationalAcceptanceSuite must use isolated fake adapters/stores. It runs sequentially, caps case count, and marks a case over budget when it returns after the configured elapsed-time ceiling. It cannot forcibly interrupt an arbitrary Python callback, so it must never be used to execute real external side effects.
8. No scheduler, daemon, background worker, distributed coordinator, or automatic retention job is introduced.

## Production integration requirements

- Replace in-memory metrics and approval/checkpoint stores with durable backends before production.
- Export metrics through a controlled telemetry adapter with cardinality limits.
- Connect readiness probes to actual dependency health endpoints.
- Enforce retention and legal-hold policies in a durable data layer with audit trails.
- Store audit events in append-only or tamper-evident infrastructure and review them periodically.
- Run failure-injection scenarios against isolated test environments before release.
- Configure a durable telemetry backend and review metric cardinality and retention limits before production.

The default acceptance suite allows at most 100 cases and records a case as over budget after 30 seconds. These are observation ceilings checked after the callback returns, not hard thread/process interruption guarantees.

## Validation

Run:

```bash
python -m pip install -e ".[dev]"
pytest -q tests/test_agent_harness_h001.py tests/test_agent_harness_h002.py tests/test_agent_harness_h003.py tests/test_agent_harness_h004.py tests/test_agent_harness_h005.py tests/test_agent_harness_h006.py tests/test_agent_harness_h007.py
```

Full-repository GitHub Actions CI is required before acceptance. The H007 integration test exercises the full governed path with fake local adapters and no external network or real-world side effects.
