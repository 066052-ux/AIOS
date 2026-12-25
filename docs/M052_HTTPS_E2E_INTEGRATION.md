# M052 Gate F4 — Separate-process HTTPS integration

Status: automated integration evidence, not production certification.

## What this gate proves

The test suite starts the anchor HTTP server in a distinct operating-system process, wraps its listening socket in TLS, and uses the production `HTTPSAnchorSubmitter` implementation over a real loopback TCP/TLS connection.

The integration test verifies:

- TLS certificate trust and hostname validation;
- bearer-token authentication and tenant authorization through injected host adapters;
- tenant-scoped producer public-key resolution from a file-backed registry;
- producer signature validation and anchor receipt signing;
- receipt signature verification by the client-side test;
- identical retry returns the original receipt and signature;
- terminating and restarting the anchor process preserves the exact accepted receipt and idempotent response;
- a trusted certificate for `localhost` is rejected when the client connects using the IP address instead.

The test certificate, bearer credential and Ed25519 seeds are ephemeral test fixtures. They are not deployment credentials or production key custody.

## What this gate does not prove

Both processes and databases run on the same CI runner. This is a process/network boundary test, not an independently administered trust domain. It does not establish protection against host administrator, kernel, CI runner, or anchor operator compromise.

It does not provide a production identity provider, cloud KMS/HSM integration, certificate automation, external IAM, rate limiting, multi-node consensus, backup/restore evidence, anti-rollback protection, monitoring, or incident response.

## Execution

Run the repository test suite through GitHub Actions. The CI workflow runs `pytest -q` on Python 3.11. No local test execution is claimed by this change.

