# KEE V1.0 Release Readiness Checklist

Current package version: 0.40.0  
Release status: NOT RELEASED

## Automated gates

  [x] Python 3.11 CI passes.
  [x] Python 3.12 CI passes.
  [x] Python 3.13 CI passes.
  [x] Full test suite passes on every matrix version.
  [x] PEP 517 wheel builds on every matrix version.
  [x] Wheel installs into a fresh virtual environment outside the source tree.
  [x] Installed wheel CLI, public API, registry data and optional MCP imports pass.
  [x] pip check passes for editable and wheel installs.
  [x] MCP SDK v2 in memory client/server handshake passes.
  [x] SQLite migration, integrity, backup and restore tests pass.
  [x] End to end approval, execution, verification and restart/recovery fixture passes.

## Security and operations gates

  [ ] Threat model reviewed for MCP and host runtime boundaries.
  [ ] Host authentication, authorization policy, approval store protection and credential handling documented.
  [ ] Default deny, tool allowlist, immutable approval fingerprint, expiry, policy version and idempotency checks verified.
  [ ] Audit retention, backup, restore, access control and tamper detection limitations documented.
  [ ] External handlers provide explicit timeout/cancellation/compensation guarantees.
  [ ] No arbitrary code, shell, unrestricted SQL or URL fetch exposed.
  [ ] No automatic knowledge promotion or task resumption.
  [ ] Live deployment connectivity is tested separately before claiming ChatGPT/plugin integration.

## Release integrity gates

  [ ] M001–M047 inventory reconciled; duplicate or overlapping capabilities documented.
  [ ] Public API and schema compatibility reviewed.
  [ ] Fresh install and upgrade-from-supported-version migration fixtures pass.
- [ ] README, CLI help, installation, configuration, examples and migration docs match actual behavior.
- [ ] Performance claims include reproducible baseline, environment, dataset and repetitions.
- [ ] Final CI evidence and commit SHA recorded.
- [ ] Maintainer explicitly approves merge and version bump.
- [ ] Only after all applicable gates pass: update version, build artifacts, tag and publish V1.0.

A passing test suite alone is not sufficient to declare V1.0. No release version or tag is changed by this checklist.


## Latest automated evidence

Automated gates above are checked only for the recorded CI commit below; human security, deployment and maintainer approval gates remain open.

- Commit: `a7f413e42044a2dc7c2b29a15a11636ca1610338`
- GitHub Actions run: `51775828610` (success)
- Python 3.11: 305 passed; wheel build, clean install, `pip check` and installed-wheel smoke test passed.
- Python 3.12: 305 passed; wheel build, clean install, `pip check` and installed-wheel smoke test passed.
- Python 3.13: 305 passed; wheel build, clean install, `pip check` and installed-wheel smoke test passed.

These results do not close the remaining human security review, full M001–M040 traceability, deployment validation or explicit release-approval gates.
