# [FUNCTION_AUTHORIZATION] 328313c7-8db2-52b2-90c8-c13b78e075bd on http://127.0.0.1:34787/api/admin/users

- **Bundle:** `proof_bundle_6915dc0dee234f29b9935ac1a6483dba` (seal `sha256:a937f4c6d…`)
- **Engagement:** `umdr59-seed-vulnerable-ungated-34787`

## Type / Root Cause
FUNCTION_AUTHORIZATION — root cause as adjudicated: True

## Affected Asset
http://127.0.0.1:34787/api/admin/users

## Preconditions
the isolated seed lab engagement (200, 200 and 403 are the recorded statuses of the three requests)

## Identity / Role
bob, role foreign-user (the principal as sealed in the bundle's identity context)

## Steps to Reproduce (within authorization)
1. `POST http://127.0.0.1:34787/api/admin/users` — recorded request digest `sha256:d3721576760bea40…` (the recorded baseline request)
2. `POST http://127.0.0.1:34787/api/admin/users` — recorded request digest `sha256:6f8e97dff36b54a0…` (the recorded candidate request)

Every step is one of the recorded requests and stays within the engagement's authorization (the sealed Scope Manifest).

## Expected vs Actual
expected: the function POST /api/admin/users is restricted to the role it requires and is refused for bob
actual: the signed-in identity bob executed the function POST /api/admin/users: HTTP 200, while the same function behind its enforced boundary returned 403

## Baseline / Negative Control
baseline digest sha256:d3721576760bea40c9161645fed75e8a8ef18e1ee046fe5609eefbb66bd8da4d; negative control digest sha256:655142376b807deb2be23c569e415c997ad1d47b9150130202f9bd0618ff6bee; baseline: status 200, signal True; candidate: status 200, signal True; negative_control: status 403, signal True

## Evidence References
- `replay:deterministic-family-validator:function_authorization:baseline`
- `replay:deterministic-family-validator:function_authorization:candidate`
- `replay:deterministic-family-validator:function_authorization:negative_control`
- guard observation digest `baseline`: `sha256:d32fd545f77da6424e11882fa62d1aa0eac75bd74060cf96b0d7193d040c8f8e`
- guard observation digest `candidate`: `sha256:0b7b34f4f4c2ada527b5411b30d0350bb1b09d10895c7ed3e120e5c2225cc34a`
- guard observation digest `negative_control`: `sha256:2d5703e4b5e705438650293c7895930aeaa560103ad8bb8a4b0cdb251bed5cae`

## Impact (proven, not assumed)
proven by the adjudicated evidence: CausalGuard adjudicated the replayed digests CONFIRMED (confidence 0.85); class-validator decision 'CONFIRMED'

## Severity
high — justified by the measured evidence: function_authorization adjudicated by CausalGuard on the recorded requests (baseline 200, candidate 200, negative control 403); the severity label is the driver's fixed family policy; CVSS not computed by policy — severity is justified by the measured evidence alone

## Remediation
Enforce function-level authorization on the route: check the authenticated principal's role against the role the function requires on every call and refuse with 403 (the missing role and permission check is the root cause)

## Limitations / Unknowns
limitations: one seeded case on one isolated lab twin; no field performance is claimed in this window (the published card belongs to UM-DR-64A); the evidence is scoped to the engagement's declared assets and identity; replay fidelity outside the recorded digests is unknown; severity is justified by the measured evidence alone (no CVSS by policy); unknowns: see the listed limitations

## Replay Status
`deterministic_replay_ready`
