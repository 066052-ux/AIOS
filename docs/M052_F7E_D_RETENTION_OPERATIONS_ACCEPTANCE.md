# M052 F7E-D — Retention Operations Acceptance Matrix

Status: acceptance criteria for a future host-side implementation. These checks are not claims that a scheduler, metrics exporter or policy store already exists.

## A. Policy calculation

| ID | Scenario | Expected result |
|---|---|---|
| POL-01 | Request freshness age, future skew, bounded clock error, retry window and margin are configured | Host computes `H = max(A + F + C + M, R + M)` |
| POL-02 | Any required bound is absent or unbounded | Host refuses to claim a finite replay-history guarantee |
| POL-03 | Configured retention is shorter than computed minimum | Configuration is rejected |
| POL-04 | Retry/recovery window exceeds freshness window | Retry/recovery window plus margin governs |
| POL-05 | Future skew is non-zero | Retention includes future skew because a request may be issued ahead of first receipt |
| POL-06 | Clock assumptions or validation settings change | Host requires policy re-evaluation before applying the shorter horizon |

## B. Cutoff and batching

| ID | Scenario | Expected result |
|---|---|---|
| BAT-01 | Row timestamp is strictly earlier than cutoff | Row is eligible |
| BAT-02 | Row timestamp equals cutoff | Row is retained |
| BAT-03 | More eligible rows exist than batch size | One invocation deletes no more than batch size |
| BAT-04 | Several batches are needed | Host reuses one fixed cutoff for the drain cycle |
| BAT-05 | Batch deletes fewer rows than requested | Host may end the drain cycle |
| BAT-06 | Time budget expires between batches | Host stops cleanly; next run resumes with a new cycle |
| BAT-07 | Legacy NULL timestamps exist | At most one bounded backfill batch is attempted per invocation; failure rolls back that invocation |

## C. Scheduling and contention

| ID | Scenario | Expected result |
|---|---|---|
| SCH-01 | Cleanup is not explicitly enabled | No cleanup runs |
| SCH-02 | Maintenance worker starts | It uses the configured database and policy, not a guessed default |
| SCH-03 | Another SQLite writer holds the lock | Cleanup waits only within the configured timeout and reports outcome |
| SCH-04 | Transient busy/locked error | Host retries only under bounded backoff and retry budget |
| SCH-05 | Permanent data/schema error | Host stops retrying and raises an operator-visible alert |
| SCH-06 | Two workers target the same database | SQLite serializes writes; host does not claim distributed leader election |
| SCH-07 | Workers run on separate hosts | Deployment is rejected unless a separately validated shared-storage/coordination design exists |

## D. Observability and privacy

| ID | Scenario | Expected result |
|---|---|---|
| OBS-01 | Every cleanup attempt completes | Run count, result class and duration are recorded |
| OBS-02 | Rows are deleted | Deleted-row counter increases only after commit |
| OBS-03 | A batch rolls back | Deleted-row counter does not increase |
| OBS-04 | NULL timestamp backlog remains | Backlog metric/alert exposes continued accumulation |
| OBS-05 | Repeated failures occur | Alert includes bounded error class and run identifier |
| OBS-06 | Message IDs or payloads are present | They are not metric labels or ordinary operational log fields |
| OBS-07 | Metric cardinality is reviewed | Labels are bounded enums; no per-request identifiers or arbitrary paths |

## E. Recovery and auditability

| ID | Scenario | Expected result |
|---|---|---|
| REC-01 | Process exits before batch commit | SQLite rolls back that batch; later run can retry |
| REC-02 | Earlier batches committed before a later failure | Earlier batches remain committed; failure is reported for the current batch |
| REC-03 | Legacy timestamp cannot be parsed | Current transaction rolls back; row is not silently skipped |
| REC-04 | Database reports disk/I/O/corruption error | Cleanup stops; no automatic database deletion/recreation |
| REC-05 | Operator repairs/quarantines malformed data | Repair is separately authorized and auditable before retry |
| REC-06 | Cleanup deletes a request row | Operator documentation states replay/idempotency/equivocation history for that ID is also removed |
| REC-07 | Backup restore is performed | Restored database and its replay-history horizon are verified before traffic resumes |

## F. Release gates for a future implementation

A host-side implementation is not ready for production until all applicable items are evidenced:

1. Policy inputs and computed horizon are inspectable and versioned.
2. The configured horizon is not shorter than the documented minimum.
3. Cleanup is disabled by default and requires explicit operator enablement.
4. Fixed-cutoff bounded drains are tested, including interruption between batches.
5. Lock contention, transient retry, retry exhaustion and permanent-error paths are tested.
6. Metrics and structured logs are tested for commit correctness and sensitive-data exclusion.
7. Backlog and malformed timestamp alert paths are tested.
8. Backup/restore and recovery procedures are documented and exercised.
9. Tests demonstrate that deleting a record ends the corresponding local idempotency/replay-history guarantee.
10. Deployment documentation clearly limits the guarantee to the shared SQLite database deployment.

No production-readiness claim follows from documentation acceptance alone. Each implementation gate requires test evidence in the implementing pull request.
