# [SQLI_DIFFERENTIAL] a04ffa61-fd69-5690-958d-6e085b72ac56 on http://127.0.0.1:33199/api/search

- **Bundle:** `proof_bundle_a8fe3930bb934d9f866497331b803444` (seal `sha256:4fa015684…`)
- **Engagement:** `umdr59-seed-vulnerable-discovery_gated-33199`

## Type / Root Cause
SQLI_DIFFERENTIAL — root cause as adjudicated: True

## Affected Asset
http://127.0.0.1:33199/api/search

## Preconditions
the isolated seed lab engagement (200, 200 and 200 are the recorded statuses of the three requests)

## Identity / Role
no vault-bound principal, role foreign-user (the role as sealed in the bundle's identity context)

## Steps to Reproduce (within authorization)
1. `POST http://127.0.0.1:33199/api/search` — recorded request digest `sha256:a0a19b5487b463c3…` (the recorded baseline request)
2. `POST http://127.0.0.1:33199/api/search` — recorded request digest `sha256:76bc798832bdd7d8…` (the recorded candidate request)

Every step is one of the recorded requests and stays within the engagement's authorization (the sealed Scope Manifest).

## Expected vs Actual
expected: the parameter q is treated as data: a boolean tautology in it returns the same result set as a legal value
actual: a tautology-shaped value in q changed the result set of POST /api/search (HTTP 200: 1 -> 4 results), while the same value in an inert location left it unchanged (200)

## Baseline / Negative Control
baseline digest sha256:a0a19b5487b463c3d40eecabb8970b8b1e808ff750d23607e8fd96fe5c1be11b; negative control digest sha256:6791be50c45a5f919e353d974ef3f717974529af8044aa25791730b4203f9624; baseline: status 200, signal True; candidate: status 200, signal True; negative_control: status 200, signal True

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
