# [JWT_VALIDATION_FLOW] f4f021e1-4e78-5a50-9c62-28f993423bde on http://127.0.0.1:33199/api/auth/me

- **Bundle:** `proof_bundle_ddd195d2f72849e196dc05aa0f1450f0` (seal `sha256:bcb66aa17…`)
- **Engagement:** `umdr59-seed-vulnerable-discovery_gated-33199`

## Type / Root Cause
JWT_VALIDATION_FLOW — root cause as adjudicated: True

## Affected Asset
http://127.0.0.1:33199/api/auth/me

## Preconditions
the isolated seed lab engagement (200, 200 and 401 are the recorded statuses of the three requests)

## Identity / Role
no vault-bound principal, role foreign-user (the role as sealed in the bundle's identity context)

## Steps to Reproduce (within authorization)
1. `GET http://127.0.0.1:33199/api/auth/me` — recorded request digest `sha256:5f8ba9edcf661a8c…` (the recorded baseline request)
2. `GET http://127.0.0.1:33199/api/auth/me` — recorded request digest `sha256:58b5218025a2e963…` (the recorded candidate request)

Every step is one of the recorded requests and stays within the engagement's authorization (the sealed Scope Manifest).

## Expected vs Actual
expected: a token whose signature is not verified is refused with 401, exactly like an expired token
actual: a structurally forged token (algorithm none, no signature) was accepted by GET /api/auth/me: HTTP 200 serving identity 'admin'; the expired, correctly-signed control token was refused (401)

## Baseline / Negative Control
baseline digest sha256:5f8ba9edcf661a8cbe57149f850008682c0250afc708cf041ab122d199d91ddd; negative control digest sha256:0074349353f5d019ddf7e61094890fdcc66fa601911976babb1abfa887ebcf6b; baseline: status 200, signal True; candidate: status 200, signal True; negative_control: status 401, signal True

## Evidence References
- `replay:deterministic-family-validator:jwt_validation_flow:baseline`
- `replay:deterministic-family-validator:jwt_validation_flow:candidate`
- `replay:deterministic-family-validator:jwt_validation_flow:negative_control`
- guard observation digest `baseline`: `sha256:7a7312c15c9cd8025ca5fc9a02bc275fc5e829c00e03de632d8466cdb696c15a`
- guard observation digest `candidate`: `sha256:081e369763cfe9bbfe44de31c5f2c4eefae54d156df9743bfee78d08c0250ca5`
- guard observation digest `negative_control`: `sha256:117c2132cf4dd8030dbf0687b2cf6e411711d81717bc16d8c53eddef773b2cbd`

## Impact (proven, not assumed)
proven by the adjudicated evidence: CausalGuard adjudicated the replayed digests CONFIRMED (confidence 0.82); class-validator decision 'CONFIRMED'

## Severity
high — justified by the measured evidence: jwt_validation_flow adjudicated by CausalGuard on the recorded requests (baseline 200, candidate 200, negative control 401); the severity label is the driver's fixed family policy; CVSS not computed by policy — severity is justified by the measured evidence alone

## Remediation
Verify the JWT signature with the server's key on every request and reject unsigned or unexpected algorithms (alg none) with 401: the missing signature verification is the root cause

## Limitations / Unknowns
limitations: one seeded case on one isolated lab twin; no field performance is claimed in this window (the published card belongs to UM-DR-64A); the evidence is scoped to the engagement's declared assets and identity; replay fidelity outside the recorded digests is unknown; severity is justified by the measured evidence alone (no CVSS by policy); unknowns: see the listed limitations

## Replay Status
`deterministic_replay_ready`
