# [SQLI_DIFFERENTIAL] 28f88263-0650-583b-9513-271adbc4da8e on http://127.0.0.1:34787/api/products?q=%27%20OR%20%271%27%3D%271%27--%20-

- **Bundle:** `proof_bundle_7eb937d8096e47ec8ccc869f4547dcc5` (seal `sha256:c9ec0a95f…`)
- **Engagement:** `umdr59-seed-vulnerable-ungated-34787`

## Type / Root Cause
SQLI_DIFFERENTIAL — root cause as adjudicated: True

## Affected Asset
http://127.0.0.1:34787/api/products?q=%27%20OR%20%271%27%3D%271%27--%20-

## Preconditions
the isolated seed lab engagement (200, 200 and 200 are the recorded statuses of the three requests)

## Identity / Role
no vault-bound principal, role foreign-user (the role as sealed in the bundle's identity context)

## Steps to Reproduce (within authorization)
1. `GET http://127.0.0.1:34787/api/products?q=widget` — recorded request digest `sha256:bd13e0792dfe764b…` (the recorded baseline request)
2. `GET http://127.0.0.1:34787/api/products?q=%27%20OR%20%271%27%3D%271%27--%20-` — recorded request digest `sha256:df2d5687745d2b40…` (the recorded candidate request)

Every step is one of the recorded requests and stays within the engagement's authorization (the sealed Scope Manifest).

## Expected vs Actual
expected: the parameter q is treated as data: a boolean tautology in it returns the same result set as a legal value
actual: a tautology-shaped value in q changed the result set of GET /api/products (HTTP 200: 1 -> 4 results), while the same value in an inert location left it unchanged (200)

## Baseline / Negative Control
baseline digest sha256:bd13e0792dfe764bc873c4a1d9072256b8f8a9a9009f05b04c910387a9c443a6; negative control digest sha256:944376554309e059622591de976603453bb2e611e4be928ae1eae780ce39a503; baseline: status 200, signal True; candidate: status 200, signal True; negative_control: status 200, signal True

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
