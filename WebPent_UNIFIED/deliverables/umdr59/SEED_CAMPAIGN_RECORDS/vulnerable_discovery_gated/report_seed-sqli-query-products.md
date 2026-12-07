# [SQLI_DIFFERENTIAL] 91860e1d-0b1c-5072-b51e-85a542df9cfb on http://127.0.0.1:33199/api/products?q=%27%20OR%20%271%27%3D%271%27--%20-

- **Bundle:** `proof_bundle_2c9eb3482d75474a9f99f81239229638` (seal `sha256:cf53a469f…`)
- **Engagement:** `umdr59-seed-vulnerable-discovery_gated-33199`

## Type / Root Cause
SQLI_DIFFERENTIAL — root cause as adjudicated: True

## Affected Asset
http://127.0.0.1:33199/api/products?q=%27%20OR%20%271%27%3D%271%27--%20-

## Preconditions
the isolated seed lab engagement (200, 200 and 200 are the recorded statuses of the three requests)

## Identity / Role
no vault-bound principal, role foreign-user (the role as sealed in the bundle's identity context)

## Steps to Reproduce (within authorization)
1. `GET http://127.0.0.1:33199/api/products?q=widget` — recorded request digest `sha256:5ee6514622b4ab6a…` (the recorded baseline request)
2. `GET http://127.0.0.1:33199/api/products?q=%27%20OR%20%271%27%3D%271%27--%20-` — recorded request digest `sha256:e80d6c24a57e91ef…` (the recorded candidate request)

Every step is one of the recorded requests and stays within the engagement's authorization (the sealed Scope Manifest).

## Expected vs Actual
expected: the parameter q is treated as data: a boolean tautology in it returns the same result set as a legal value
actual: a tautology-shaped value in q changed the result set of GET /api/products (HTTP 200: 1 -> 4 results), while the same value in an inert location left it unchanged (200)

## Baseline / Negative Control
baseline digest sha256:5ee6514622b4ab6a4e1cca7399df5ce68438e43a90793e53d5e7c92f9a8086ab; negative control digest sha256:14ff0867094ebdce22ed1d3c1ec46bdd13534d706343ef2b993442998008f120; baseline: status 200, signal True; candidate: status 200, signal True; negative_control: status 200, signal True

## Evidence References
- `replay:deterministic-family-validator:sqli_differential:baseline`
- `replay:deterministic-family-validator:sqli_differential:candidate`
- `replay:deterministic-family-validator:sqli_differential:negative_control`
- guard observation digest `baseline`: `sha256:bce57340b11d0298182ab508bd973c15cba6bbfd6ac5d58d1fdf0e078c12ae5a`
- guard observation digest `candidate`: `sha256:02f33f222f2fa40cf9ee97843d6fb40c58a06f05dd65f9a9e62dacae194c395f`
- guard observation digest `negative_control`: `sha256:bce57340b11d0298182ab508bd973c15cba6bbfd6ac5d58d1fdf0e078c12ae5a`

## Impact (proven, not assumed)
proven by the adjudicated evidence: CausalGuard adjudicated the replayed digests CONFIRMED (confidence 0.85); class-validator decision 'CONFIRMED'

## Severity
high — justified by the measured evidence: sqli_differential adjudicated by CausalGuard on the recorded requests (baseline 200, candidate 200, negative control 200); the severity label is the driver's fixed family policy; CVSS not computed by policy — severity is justified by the measured evidence alone

## Remediation
Use prepared, parameterized (bound) statements for every value that reaches the query and never concatenate input into SQL: the string-built query is the root cause of the sql injection

## Limitations / Unknowns
limitations: one seeded case on one isolated lab twin; no field performance is claimed in this window (the published card belongs to UM-DR-64A); the evidence is scoped to the engagement's declared assets and identity; replay fidelity outside the recorded digests is unknown; severity is justified by the measured evidence alone (no CVSS by policy); unknowns: see the listed limitations

## Replay Status
`deterministic_replay_ready`
