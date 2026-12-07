# [SQLI_DIFFERENTIAL] 1fedddf7-73e7-5fde-8730-80ae4a12465b on http://127.0.0.1:34787/api/search

- **Bundle:** `proof_bundle_2301866fd44f4e4a8b4d62e776f8c4fd` (seal `sha256:c0f84feb0…`)
- **Engagement:** `umdr59-seed-vulnerable-ungated-34787`

## Type / Root Cause
SQLI_DIFFERENTIAL — root cause as adjudicated: True

## Affected Asset
http://127.0.0.1:34787/api/search

## Preconditions
the isolated seed lab engagement (200, 200 and 200 are the recorded statuses of the three requests)

## Identity / Role
no vault-bound principal, role foreign-user (the role as sealed in the bundle's identity context)

## Steps to Reproduce (within authorization)
1. `POST http://127.0.0.1:34787/api/search` — recorded request digest `sha256:3358773385c4df06…` (the recorded baseline request)
2. `POST http://127.0.0.1:34787/api/search` — recorded request digest `sha256:5a5956bd347332e6…` (the recorded candidate request)

Every step is one of the recorded requests and stays within the engagement's authorization (the sealed Scope Manifest).

## Expected vs Actual
expected: the parameter q is treated as data: a boolean tautology in it returns the same result set as a legal value
actual: a tautology-shaped value in q changed the result set of POST /api/search (HTTP 200: 1 -> 4 results), while the same value in an inert location left it unchanged (200)

## Baseline / Negative Control
baseline digest sha256:3358773385c4df06ba1c243f93154f50db42781c2b8b644302173d6c33fafbf4; negative control digest sha256:871afc64818eb00c0636c6a8b317a4887e9a7f92ac681095bc8edce22a9a3392; baseline: status 200, signal True; candidate: status 200, signal True; negative_control: status 200, signal True

## Evidence References
- `replay:deterministic-family-validator:sqli_differential:baseline`
- `replay:deterministic-family-validator:sqli_differential:candidate`
- `replay:deterministic-family-validator:sqli_differential:negative_control`
- guard observation digest `baseline`: `sha256:37237f247c851a1a1c6147dbccfc886b303b5d540e1833ee6c58f41c9e3bfcd2`
- guard observation digest `candidate`: `sha256:69d8ff8a30580f9381d26d4f002b093bdcfeef85d2af90c9794e2346224dd667`
- guard observation digest `negative_control`: `sha256:37237f247c851a1a1c6147dbccfc886b303b5d540e1833ee6c58f41c9e3bfcd2`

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
