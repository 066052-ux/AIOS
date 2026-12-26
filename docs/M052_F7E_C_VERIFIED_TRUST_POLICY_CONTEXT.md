# M052 F7E-C: Verified Trust Policy Context

## Purpose

Phase 3E-0 exposes the result of the existing transaction-bound Trust Policy verifier as an immutable context that later domain adapters can consume. It does not create a second trust-policy verification path.

## API

- `verify_trust_policy_candidate_context(...)` performs the same checks as the transaction-bound Trust Policy verifier and returns `VerifiedTrustPolicyContext`.
- `VerifiedTrustPolicyContext.state` is the exact `VerifiedDomainState` binding for the supplied unified-state candidate.
- `VerifiedTrustPolicyContext.verified_policy` is the existing `VerifiedTransparencyTrustPolicy` returned only after policy signatures, history, Approver Root generation, scope, sequence, predecessor, and validity checks succeed.
- `verified_policy.log_key_registry` is the immutable `StaticTransparencyLogKeyRegistry` derived by the existing policy verifier. Consumers must resolve log keys through this registry; they must not accept a public key supplied by a Publication Receipt or untrusted caller.
- `verify_trust_policy_candidate(...)` remains the registry callback API and returns only `VerifiedDomainState` for compatibility.

## Trust boundary

The context is valid only for the candidate and validation context passed to the verifier. It is not a transferable signature, a persisted trust anchor, or proof that a caller-supplied candidate has been accepted by the unified state store. A consumer must preserve the exact candidate binding and only use the context produced inside the transaction's verifier callback path.

The Approver Root genesis keys, thresholds, policy identity, and scope remain out-of-band verifier inputs. Historical `accepted_at` and current `verification_time` are still not trusted time sources.

## Scope

This phase does not implement ARCA Epoch verification, Transparency Tree Head verification, an independent Transparency Log, remote custody, WORM storage, KMS/HSM integration, or production deployment. Those require separate protocol and runtime work.
