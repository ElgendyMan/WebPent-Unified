# [TENANT_ISOLATION] b165d850-f332-5f6a-bdb4-0be3811d5939 on http://127.0.0.1:33199/api/tenants/tenant-b/projects

- **Bundle:** `proof_bundle_3ee18f11482b4f4c8d1babdc8915748e` (seal `sha256:b471e88e3…`)
- **Engagement:** `umdr59-seed-vulnerable-discovery_gated-33199`

## Type / Root Cause
TENANT_ISOLATION — root cause as adjudicated: True

## Affected Asset
http://127.0.0.1:33199/api/tenants/tenant-b/projects

## Preconditions
the isolated seed lab engagement (200, 200 and 404 are the recorded statuses of the three requests)

## Identity / Role
carol, role foreign-user (the principal as sealed in the bundle's identity context)

## Steps to Reproduce (within authorization)
1. `GET http://127.0.0.1:33199/api/tenants/tenant-a/projects` — recorded request digest `sha256:86a593123a09feb8…` (the recorded baseline request)
2. `GET http://127.0.0.1:33199/api/tenants/tenant-b/projects` — recorded request digest `sha256:42d154284a721e14…` (the recorded candidate request)

Every step is one of the recorded requests and stays within the engagement's authorization (the sealed Scope Manifest).

## Expected vs Actual
expected: a tenant's resources are readable only by that tenant's members; another tenant's resource is refused
actual: the signed-in identity carol read the resource /api/tenants/tenant-b/projects of another tenant: HTTP 200, while the nonexistent-tenant boundary control returned 404

## Baseline / Negative Control
baseline digest sha256:86a593123a09feb80a28e10e553f063d6060baf69c4a4f2a98eb373511856685; negative control digest sha256:46d26e4abf1dfd02fa42dc378c7ee97ca65240c26a7cbb8502bde3f0e45653ff; baseline: status 200, signal True; candidate: status 200, signal True; negative_control: status 404, signal True

## Evidence References
- `replay:deterministic-family-validator:tenant_isolation:baseline`
- `replay:deterministic-family-validator:tenant_isolation:candidate`
- `replay:deterministic-family-validator:tenant_isolation:negative_control`
- guard observation digest `baseline`: `sha256:851d9047dcb27484a11798dbe75631474f5a1c4c14d904a57db1daa2c0016ceb`
- guard observation digest `candidate`: `sha256:90a096f8501300a9e1f3dd8baffa2bf9dbeecceb20c0852f5873797834dbac7b`
- guard observation digest `negative_control`: `sha256:dbac85793bb272f86804e546c64828d62839254fde4f2b73ff9dfbf4bfd92fa1`

## Impact (proven, not assumed)
proven by the adjudicated evidence: CausalGuard adjudicated the replayed digests CONFIRMED (confidence 0.85); class-validator decision 'CONFIRMED'

## Severity
high — justified by the measured evidence: tenant_isolation adjudicated by CausalGuard on the recorded requests (baseline 200, candidate 200, negative control 404); the severity label is the driver's fixed family policy; CVSS not computed by policy — severity is justified by the measured evidence alone

## Remediation
Scope every tenant-backed query to the authenticated principal's tenant, derived server-side and never from the request path alone, and refuse cross-tenant access with 403 or 404 (the missing tenant isolation check is the root cause)

## Limitations / Unknowns
limitations: one seeded case on one isolated lab twin; no field performance is claimed in this window (the published card belongs to UM-DR-64A); the evidence is scoped to the engagement's declared assets and identity; replay fidelity outside the recorded digests is unknown; severity is justified by the measured evidence alone (no CVSS by policy); unknowns: see the listed limitations

## Replay Status
`deterministic_replay_ready`
