# M003 — Scientific Validation Foundation

## Delivered

- Safe AST-based dimensional analysis for equations.
- SI base-dimension vectors, represented as exponent maps (for example force = M·L·T⁻²).
- Restricted numeric constraint checks (>, >=, <, <=, ==, !=).
- Machine-readable validation reports with passed / failed / unknown states.
- CLI entry point for validation.
- Tests for valid equations, dimension mismatch, missing symbols, and constraint boundaries.

## CLI

```bash
kee "牛顿第二定律" --validate-equation "F = m * a" \
  --symbol-dimensions '{"F":{"M":1,"L":1,"T":-2},"m":{"M":1},"a":{"L":1,"T":-2}}'

kee "盈亏平衡" --validate-equation "Q = FC / (P - VC)" \
  --symbol-dimensions '{"Q":{"N":1},"FC":{"C":1},"P":{"C":1,"N":-1},"VC":{"C":1,"N":-1}}' \
  --constraints '["P > VC"]' --values '{"P":100,"VC":60}'
```

## Validation semantics

- `passed`: all requested checks were evaluated and passed.
- `failed`: at least one evaluated check failed.
- `unknown`: required symbols or values are missing, or the expression is unsupported.

A dimensional match is a necessary consistency check, not proof that a formula is scientifically true. The engine does not yet infer dimensions from natural-language unit labels or validate arbitrary model semantics.
