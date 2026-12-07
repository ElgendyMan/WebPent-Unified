# [STATE_INVARIANT] 869d32ba-2b35-5dbd-9511-e9a8ded85fda on http://127.0.0.1:33199/api/cart/items

- **Bundle:** `proof_bundle_0dc0ae29c9a94dd8a37a1b1f2d4173f5` (seal `sha256:811f43c03…`)
- **Engagement:** `umdr59-seed-vulnerable-discovery_gated-33199`

## Type / Root Cause
STATE_INVARIANT — root cause as adjudicated: True

## Affected Asset
http://127.0.0.1:33199/api/cart/items

## Preconditions
the isolated seed lab engagement (200, 200 and 422 are the recorded statuses of the three requests)

## Identity / Role
alice, role foreign-user (the principal as sealed in the bundle's identity context)

## Steps to Reproduce (within authorization)
1. `POST http://127.0.0.1:33199/api/cart/items` — recorded request digest `sha256:66d4d2bd2dc76409…` (the recorded baseline request)
2. `POST http://127.0.0.1:33199/api/cart/items` — recorded request digest `sha256:687be6723be82a63…` (the recorded candidate request)

Every step is one of the recorded requests and stays within the engagement's authorization (the sealed Scope Manifest).

## Expected vs Actual
expected: the field 'line_total' never falls below 0
actual: the signed-in identity alice submitted quantity=-5 (the baseline request's quantity was 2) and the served representation carries line_total=-500 (POST /api/cart/items): HTTP 200; the paired boundary value was refused (422)

## Baseline / Negative Control
baseline digest sha256:66d4d2bd2dc7640953811eafee80dce173dbd8dbdc101d6f3b1e1fb9d157f6ae; negative control digest sha256:9f5b26375e0ba3b1396536487680bb72c829b2914ee6c36806b2160d844dd39b; baseline: status 200, signal True; candidate: status 200, signal True; negative_control: status 422, signal True

## Evidence References
- `replay:deterministic-family-validator:state_invariant:baseline`
- `replay:deterministic-family-validator:state_invariant:candidate`
- `replay:deterministic-family-validator:state_invariant:negative_control`
- guard observation digest `baseline`: `sha256:a8fddd2e4d23daa2cb808bfe0a6fe24700adaffea26518bb476b74f7269a6ec9`
- guard observation digest `candidate`: `sha256:e747693c64970a199db14b8bba5e0883ae85c2bfaad765c46f1bc261b3393094`
- guard observation digest `negative_control`: `sha256:552d6582fd1b45a3925d4eb84729d7f0e0b447e43fd658158498870fba6f310f`

## Impact (proven, not assumed)
proven by the adjudicated evidence: CausalGuard adjudicated the replayed digests CONFIRMED (confidence 0.85); class-validator decision 'CONFIRMED'

## Severity
medium — justified by the measured evidence: state_invariant adjudicated by CausalGuard on the recorded requests (baseline 200, candidate 200, negative control 422); the severity label is the driver's fixed family policy; CVSS not computed by policy — severity is justified by the measured evidence alone

## Remediation
Validate the numeric invariant server-side: reject any request whose computed quantity or total leaves the declared range (422); the missing quantity validation is the root cause

## Limitations / Unknowns
limitations: one seeded case on one isolated lab twin; no field performance is claimed in this window (the published card belongs to UM-DR-64A); the evidence is scoped to the engagement's declared assets and identity; replay fidelity outside the recorded digests is unknown; severity is justified by the measured evidence alone (no CVSS by policy); unknowns: see the listed limitations

## Replay Status
`deterministic_replay_ready`
