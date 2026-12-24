# M006 — Explicit Model Composition

Version: 0.6.0

## Purpose
Compose two or more declared model interfaces into a directed dependency graph. This milestone checks structural compatibility; it does not claim autonomous scientific law discovery.

## Input contract
Each model supplies:
- unique `id`;
- `inputs` and `outputs`, each a list of ports;
- each port has a unique `name` within its direction and may include a dimension map;
- optional `assumptions`.

Each connection explicitly maps `from_model.from_output` to `to_model.to_input`. No implicit connection is inferred from matching names.

## Checks
- model and port references exist and are unambiguous;
- each input port has at most one source;
- connected dimensions match when both sides declare dimensions;
- missing/malformed dimensions remain unresolved, not silently accepted as verified;
- dependency graph is acyclic and can be topologically ordered;
- shared names are reported but never automatically merged.

## Status
- `structurally_consistent`: graph and declared dimensions are consistent;
- `provisional`: structural graph exists but one or more dimensions are unresolved;
- `conflicted`: at least one known dimension mismatch exists.

Invalid references, duplicate IDs, duplicate input connections and cycles raise a validation error.

## CLI
Use `--compose-models` with a JSON object containing `models` and `connections`:

```bash
kee "compose energy models" --compose-models '{"models":[{"id":"source","inputs":[],"outputs":[{"name":"power","dimension":{"M":1,"L":2,"T":-3}}]},{"id":"load","inputs":[{"name":"input_power","dimension":{"M":1,"L":2,"T":-3}}],"outputs":[]}],"connections":[{"from_model":"source","from_output":"power","to_model":"load","to_input":"input_power"}]}'
```

## Limitations
Composition does not validate the underlying equations, parameter estimation, boundary conditions, causal semantics, empirical fit, or predictive performance. A structurally consistent graph is not a verified scientific model.
