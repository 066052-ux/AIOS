# M011 — Indexed Knowledge Memory and Retrieval

## Delivered capabilities
- Build an in-memory inverted index once per immutable registry snapshot.
- Preserve the existing `search()` API and `Candidate` data shape.
- Add `search_report()` with catalog version, normalized query terms, candidate counts, ranked results and limitations.
- Add `audit()` for status counts, optional metadata gaps and duplicate-fingerprint review groups.
- Duplicate candidates are surfaced for review, never silently deleted or merged.
- Ranking combines exact keyword phrases, token overlap, title matches and domain context.

## Guarantees and limits
- Deterministic ranking and stable tie-breaking.
- A new registry instance is required to load changed catalog data.
- This is an in-memory snapshot, not a persistent database or automatic learning store.
- No semantic embeddings, external source refresh, freshness inference or automatic truth promotion.
- Similar fingerprints are review signals only; semantic equivalence requires review.

## Validation
Tests cover backward compatibility, domain retrieval, type/status filters, query trace, catalog audit and duplicate detection.
