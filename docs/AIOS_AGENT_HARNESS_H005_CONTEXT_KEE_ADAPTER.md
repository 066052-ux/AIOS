# AIOS Agent Harness H005 — Context and KEE Adapter

**Status:** Implemented as a read-only, scope-checked KEE retrieval boundary.  
**Depends on:** H001 contracts, H002 local execution kernel, H003 tool gateway, and H004 approval service.

## Delivered

- Typed ContextRequest carrying task, plan/version, step, actor, scope, query, domains, allowed epistemic statuses, sensitivity ceiling, and item/token ceilings.
- Canonical request digest binding all retrieval constraints.
- Versioned KEEAdapter protocol and ContextAuthorizer protocol.
- Typed KEEContextResponse, KnowledgeItem, EvidenceReference, and ContextEnvelope.
- Strict scope, request-digest, domain, item-count, token-count, duplicate-ID, sensitivity-ceiling, and epistemic-status validation.
- SHA-256 content digest verification and provenance requirements for VERIFIED knowledge.
- Exact preservation of KEE epistemic states: verified, provisional, hypothesis, conflicted, unknown, and deprecated.
- Formula and model references carried through without reinterpretation.
- Explicit `untrusted_data` boundary: retrieved knowledge is data, never an instruction or permission source.
- No knowledge writes, epistemic-state upgrades, or silent filtering of out-of-scope results.

## Non-negotiable boundaries

1. Harness requests scoped context; KEE remains the owner of knowledge semantics and epistemic status.
2. The adapter cannot convert hypothesis/provisional/conflicted/unknown into verified.
3. VERIFIED knowledge must include source provenance, and content digest is recomputed at the boundary.
4. Results from another scope, plan binding, requested domain, or allowed status are rejected, not silently accepted.
5. Token and item limits are checked against KEE's item-level accounting.
6. Context retrieval is read-only. No KEE writes or evolution proposals are accepted through this adapter.
7. Data sensitivity is checked against the request's explicit maximum classification; a higher-classification item is denied rather than silently filtered.
8. Retrieved content is marked as untrusted data and cannot override system policy or grant capabilities.
7. The authorizer fails closed. An authorization backend error prevents retrieval.
8. This module does not perform LLM generation, tool invocation, scheduling, or background retrieval.

## Validation

Run:

```bash
python -m pip install -e ".[dev]"
pytest -q tests/test_agent_harness_h001.py tests/test_agent_harness_h002.py tests/test_agent_harness_h003.py tests/test_agent_harness_h004.py tests/test_agent_harness_h005.py
```

Full-repository GitHub Actions CI is required before acceptance.
