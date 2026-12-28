# M052 F7E-D Retention Readiness Profiles

## Why profiles exist

A deployment may need only the core cleanup interfaces, or may require an
observable operational posture before declaring the retention subsystem ready.
The readiness result now reports the selected profile explicitly.

## Core profile (default)

Call `check_retention_readiness(..., strict_observability=False)`.

- Requires a structurally valid retention policy.
- Requires the replay and request cleanup interfaces.
- Reports audit, metrics, and last-run observations individually.
- Missing optional observations remain `not_configured` or `unknown`.
- Aggregate status may be `ready` when core prerequisites pass, even if
  optional observations are not configured. This means core readiness only;
  it does not claim complete operational observability.

This preserves the existing default contract.

## Strict observability profile

Call `check_retention_readiness(..., strict_observability=True)`.

- Requires the same core prerequisites.
- Also requires a readable audit store, a functioning metrics snapshot, and an
  explicitly supplied last-run summary with status `completed`.
- Missing observations (`not_configured`), unsupported run states
  (`unknown`), unhealthy observers, and a backlog result all produce aggregate
  `degraded`.
- Missing required policy/store interfaces still produce `not_ready`.
- Recovery guidance for missing observations is advisory and always marked
  `automatic=false`.

## Read-only and safety boundaries

Both profiles are read-only. Neither invokes cleanup, retries work, mutates
stores, migrates schemas, starts schedulers, or performs recovery. Store checks
validate interface presence, not live database connectivity. A strict
`ready` result confirms only the supplied observations at check time; it does
not guarantee future cleanup success.

## Selection guidance

Use core mode when optional observability is intentionally absent or managed
outside this runtime. Use strict mode when deployment acceptance requires all
three operational observations. The embedding host owns the selection and
must not interpret core `ready` as strict operational acceptance.
