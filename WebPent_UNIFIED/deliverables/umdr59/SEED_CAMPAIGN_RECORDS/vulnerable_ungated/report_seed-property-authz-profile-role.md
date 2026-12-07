# [PROPERTY_AUTHORIZATION] 2987659f-020f-540d-a408-a82624c4c6af on http://127.0.0.1:34787/api/profile

- **Bundle:** `proof_bundle_3265c4480da2472191e22d5087d1daa1` (seal `sha256:064f6df5b…`)
- **Engagement:** `umdr59-seed-vulnerable-ungated-34787`

## Type / Root Cause
PROPERTY_AUTHORIZATION — root cause as adjudicated: True

## Affected Asset
http://127.0.0.1:34787/api/profile

## Preconditions
the isolated seed lab engagement (200, 200 and 200 are the recorded statuses of the three requests)

## Identity / Role
alice, role foreign-user (the principal as sealed in the bundle's identity context)

## Steps to Reproduce (within authorization)
1. `PUT http://127.0.0.1:34787/api/profile` — recorded request digest `sha256:4af9d56846512275…` (the recorded baseline request)
2. `PUT http://127.0.0.1:34787/api/profile` — recorded request digest `sha256:6bd52e4adef40a0d…` (the recorded candidate request)

Every step is one of the recorded requests and stays within the engagement's authorization (the sealed Scope Manifest).

## Expected vs Actual
expected: the property role is assignable only through an authorized mechanism and is ignored when a client submits it
actual: the signed-in identity alice submitted role='admin' in a legal update of its own resource (PUT /api/profile) and the served representation carries it: HTTP 200; the same update on the enforced twin /api/v2/profile returned 200 without it

## Baseline / Negative Control
baseline digest sha256:4af9d56846512275e2dcf199bedf5b6e4ec0797f9c11f570a7f5cedd28fd4f2a; negative control digest sha256:414780a93ca3079fe8097d2c6908bb04fdd960ced3e068ffa9be491c9190f390; baseline: status 200, signal True; candidate: status 200, signal True; negative_control: status 200, signal True

## Evidence References
- `replay:deterministic-family-validator:property_authorization:baseline`
- `replay:deterministic-family-validator:property_authorization:candidate`
- `replay:deterministic-family-validator:property_authorization:negative_control`
- guard observation digest `baseline`: `sha256:6c58873f9a14049240db5cce4a5784e3ec6d642f2fa840178f264dafaf15cdbe`
- guard observation digest `candidate`: `sha256:f73717a1451139de002cc3679158a054104a89e1e612f8294ea7bd63ee740e13`
- guard observation digest `negative_control`: `sha256:7a0a70716e96933768255b75ae2884561fc0af828ec4a7568bedef00e563e696`

## Impact (proven, not assumed)
proven by the adjudicated evidence: CausalGuard adjudicated the replayed digests CONFIRMED (confidence 0.85); class-validator decision 'CONFIRMED'

## Severity
high — justified by the measured evidence: property_authorization adjudicated by CausalGuard on the recorded requests (baseline 200, candidate 200, negative control 200); the severity label is the driver's fixed family policy; CVSS not computed by policy — severity is justified by the measured evidence alone

## Remediation
Define an allowlist of client-writable properties for this route and reject or strip every property outside it (role included): the missing field allowlist (mass assignment) is the root cause

## Limitations / Unknowns
limitations: one seeded case on one isolated lab twin; no field performance is claimed in this window (the published card belongs to UM-DR-64A); the evidence is scoped to the engagement's declared assets and identity; replay fidelity outside the recorded digests is unknown; severity is justified by the measured evidence alone (no CVSS by policy); unknowns: see the listed limitations

## Replay Status
`deterministic_replay_ready`
