# [FUNCTION_AUTHORIZATION] 66ac16fc-0ba0-54d4-82fb-47145f5f0903 on http://127.0.0.1:33199/api/admin/users

- **Bundle:** `proof_bundle_af812056a504414982d90ed366c6d9ef` (seal `sha256:36b66a95c…`)
- **Engagement:** `umdr59-seed-vulnerable-discovery_gated-33199`

## Type / Root Cause
FUNCTION_AUTHORIZATION — root cause as adjudicated: True

## Affected Asset
http://127.0.0.1:33199/api/admin/users

## Preconditions
the isolated seed lab engagement (200, 200 and 403 are the recorded statuses of the three requests)

## Identity / Role
bob, role foreign-user (the principal as sealed in the bundle's identity context)

## Steps to Reproduce (within authorization)
1. `POST http://127.0.0.1:33199/api/admin/users` — recorded request digest `sha256:65ff5a1f3fc4a937…` (the recorded baseline request)
2. `POST http://127.0.0.1:33199/api/admin/users` — recorded request digest `sha256:3693708317ddf346…` (the recorded candidate request)

Every step is one of the recorded requests and stays within the engagement's authorization (the sealed Scope Manifest).

## Expected vs Actual
expected: the function POST /api/admin/users is restricted to the role it requires and is refused for bob
actual: the signed-in identity bob executed the function POST /api/admin/users: HTTP 200, while the same function behind its enforced boundary returned 403

## Baseline / Negative Control
baseline digest sha256:65ff5a1f3fc4a93700a7be521b478da7950d9a75cab42653253dca5e91e248ac; negative control digest sha256:88a1c570597fe3f6a89ac6f3a8812847a257ec7ec979f821160601f8ebdbf289; baseline: status 200, signal True; candidate: status 200, signal True; negative_control: status 403, signal True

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
