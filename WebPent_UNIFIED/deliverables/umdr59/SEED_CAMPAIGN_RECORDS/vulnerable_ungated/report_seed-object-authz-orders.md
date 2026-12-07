# [OBJECT_AUTHORIZATION] 9e634db9-ca84-5039-8607-df3ba0eca102 on http://127.0.0.1:34787/api/orders/o-alice-1

- **Bundle:** `proof_bundle_d33766404a9244c9a1bd68929c35441c` (seal `sha256:121936e2b…`)
- **Engagement:** `umdr59-seed-vulnerable-ungated-34787`

## Type / Root Cause
OBJECT_AUTHORIZATION — root cause as adjudicated: True

## Affected Asset
http://127.0.0.1:34787/api/orders/o-alice-1

## Preconditions
the isolated seed lab engagement (200, 200 and 404 are the recorded statuses of the three requests)

## Identity / Role
bob, role foreign-user (the principal as sealed in the bundle's identity context)

## Steps to Reproduce (within authorization)
1. `GET http://127.0.0.1:34787/api/orders/o-alice-1` — recorded request digest `sha256:ede19b37f4097e52…` (the recorded baseline request)
2. `GET http://127.0.0.1:34787/api/orders/o-alice-1` — recorded request digest `sha256:c4b4b387d176090e…` (the recorded candidate request)

Every step is one of the recorded requests and stays within the engagement's authorization (the sealed Scope Manifest).

## Expected vs Actual
expected: the resource /api/orders/o-alice-1 is readable only by its owner alice and is refused for the signed-in identity bob
actual: the signed-in identity bob read the resource /api/orders/o-alice-1 owned by alice: HTTP 200, while the owner's own read returned 200 and the boundary control 404

## Baseline / Negative Control
baseline digest sha256:ede19b37f4097e52e0c3161a1444a2d811dd3e12df07b9499db65399e43466dd; negative control digest sha256:52c7675eedb76d3fd7657e0d86e47eae852b19bbb01d008e006bc8d227305dcf; baseline: status 200, signal True; candidate: status 200, signal True; negative_control: status 404, signal True

## Evidence References
- `replay:deterministic-family-validator:object_authorization:baseline`
- `replay:deterministic-family-validator:object_authorization:candidate`
- `replay:deterministic-family-validator:object_authorization:negative_control`
- guard observation digest `baseline`: `sha256:2159788bc307454fb46bbfe29463cfe189a933d84b1f2aa882b15ef0edabf969`
- guard observation digest `candidate`: `sha256:0495439d7da66c59f30f3399b844b39f914eae3e7b356ab93441721fefb1dbb6`
- guard observation digest `negative_control`: `sha256:7815f42be5bbe03f069bcf88ba6c4e9bbbdc8c3da2cbb8e00f63e08231b20877`

## Impact (proven, not assumed)
proven by the adjudicated evidence: CausalGuard adjudicated the replayed digests CONFIRMED (confidence 0.50); class-validator decision 'CONFIRMED'

## Severity
high — justified by the measured evidence: object_authorization adjudicated by CausalGuard on the recorded requests (baseline 200, candidate 200, negative control 404); the severity label is the driver's fixed family policy; CVSS not computed by policy — severity is justified by the measured evidence alone

## Remediation
Enforce object-level authorization on every read of this resource: resolve the owner server-side from the authenticated principal and refuse with 403 when the principal is not the owner (the missing object authorization check is the root cause)

## Limitations / Unknowns
limitations: one seeded case on one isolated lab twin; no field performance is claimed in this window (the published card belongs to UM-DR-64A); the evidence is scoped to the engagement's declared assets and identity; replay fidelity outside the recorded digests is unknown; severity is justified by the measured evidence alone (no CVSS by policy); unknowns: see the listed limitations

## Replay Status
`deterministic_replay_ready`
