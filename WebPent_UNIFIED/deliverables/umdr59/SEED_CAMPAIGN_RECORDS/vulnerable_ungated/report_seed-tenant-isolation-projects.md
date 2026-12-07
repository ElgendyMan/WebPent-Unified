# [TENANT_ISOLATION] 2b95172d-b5f4-5828-b83c-48b502c73e9b on http://127.0.0.1:34787/api/tenants/tenant-b/projects

- **Bundle:** `proof_bundle_ae37c98daf6e45a6be89f2ad95f05d0b` (seal `sha256:5b5bbd654…`)
- **Engagement:** `umdr59-seed-vulnerable-ungated-34787`

## Type / Root Cause
TENANT_ISOLATION — root cause as adjudicated: True

## Affected Asset
http://127.0.0.1:34787/api/tenants/tenant-b/projects

## Preconditions
the isolated seed lab engagement (200, 200 and 404 are the recorded statuses of the three requests)

## Identity / Role
carol, role foreign-user (the principal as sealed in the bundle's identity context)

## Steps to Reproduce (within authorization)
1. `GET http://127.0.0.1:34787/api/tenants/tenant-a/projects` — recorded request digest `sha256:8437c76d5ad58939…` (the recorded baseline request)
2. `GET http://127.0.0.1:34787/api/tenants/tenant-b/projects` — recorded request digest `sha256:a6125553077838ed…` (the recorded candidate request)

Every step is one of the recorded requests and stays within the engagement's authorization (the sealed Scope Manifest).

## Expected vs Actual
expected: a tenant's resources are readable only by that tenant's members; another tenant's resource is refused
actual: the signed-in identity carol read the resource /api/tenants/tenant-b/projects of another tenant: HTTP 200, while the nonexistent-tenant boundary control returned 404

## Baseline / Negative Control
baseline digest sha256:8437c76d5ad58939ed4cdff2866650bd89fc753e379cbb2c2b2cdc6544ab4411; negative control digest sha256:336ef10354d08629b7fcdeff49bbad7002630f96cc40994065e3054ca70cb4b5; baseline: status 200, signal True; candidate: status 200, signal True; negative_control: status 404, signal True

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
