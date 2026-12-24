# M007 — Formula Structure and Cross-domain Candidate Discovery

Version: 0.7.0

## Purpose
Provide a safe, deterministic representation for supported formula expressions and generate conservative cross-domain variable-link candidates.

## Formula structure
- Parse a single equation with exactly one equals sign.
- Accept numeric constants, ASCII identifiers, unary signs, addition, subtraction, multiplication, division and constant powers.
- Normalize multiplication glyphs and caret exponent notation.
- Canonicalize commutative addition and multiplication for stable syntactic fingerprints.
- Require metadata for every referenced variable.
- Return `unknown` rather than guessing when notation or metadata is unsupported.

## Cross-domain candidate discovery
Two variable symbols may be reported as a candidate link only when:
1. their records have disjoint domain labels;
2. their meaning-token Jaccard similarity meets the configured threshold;
3. units match exactly, or explicit dimension maps match.

Candidate links remain provisional. Names are not equated automatically, and lexical similarity is not proof of semantic identity.

## CLI
```bash
kee "discover cross domain formula links" --discover-formula-links '[{"id":"physics.force","domain":["physics"],"expression":"F = m * a","symbols":[{"symbol":"F","meaning":"force","unit":"N"},{"symbol":"m","meaning":"mass","unit":"kg"},{"symbol":"a","meaning":"acceleration","unit":"m/s^2"}]},{"id":"engineering.load","domain":["engineering"],"expression":"L = p * A","symbols":[{"symbol":"L","meaning":"force","unit":"N"},{"symbol":"p","meaning":"pressure","unit":"Pa"},{"symbol":"A","meaning":"area","unit":"m^2"}]}]'
```

## Limitations
This milestone does not infer formulas from arbitrary natural language, prove algebraic equivalence, convert units, establish causality, or verify empirical laws. It generates inspectable candidates for subsequent domain validation.
