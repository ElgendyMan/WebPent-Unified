# [STATE_INVARIANT] e1518636-6c05-55e5-849a-06d5cbab972f on http://127.0.0.1:34787/api/orders/o-alice-2/cancel

- **Bundle:** `proof_bundle_19b3c3b635e5415aacac43f7215bb340` (seal `sha256:a00944079…`)
- **Engagement:** `umdr59-seed-vulnerable-ungated-34787`

## Type / Root Cause
STATE_INVARIANT — root cause as adjudicated: True

## Affected Asset
http://127.0.0.1:34787/api/orders/o-alice-2/cancel

## Preconditions
the isolated seed lab engagement (200, 200 and 409 are the recorded statuses of the three requests)

## Identity / Role
alice, role foreign-user (the principal as sealed in the bundle's identity context)

## Steps to Reproduce (within authorization)
1. `POST http://127.0.0.1:34787/api/orders/o-alice-1/cancel` — recorded request digest `sha256:869e30bb16c899fd…` (the recorded baseline request)
2. `POST http://127.0.0.1:34787/api/orders/o-alice-2/cancel` — recorded request digest `sha256:e3a2712119559397…` (the recorded candidate request)

Every step is one of the recorded requests and stays within the engagement's authorization (the sealed Scope Manifest).

## Expected vs Actual
expected: the state field 'state' may move to CANCELLED only from ['PENDING']
actual: the signed-in identity alice moved the resource /api/orders/o-alice-2/cancel from state DELIVERED to CANCELLED through POST /api/orders/o-alice-2/cancel: HTTP 200; the paired control was refused (409)

## Baseline / Negative Control
baseline digest sha256:869e30bb16c899fd94aaa1a429e61232a7c8526a49a4cc63492ba32c0cb75645; negative control digest sha256:6f6743308bf109a15d1bba2a5391d5b708cc5a2103b70520d29e33b336a263ff; baseline: status 200, signal True; candidate: status 200, signal True; negative_control: status 409, signal True

## Evidence References
- `replay:deterministic-family-validator:state_invariant:baseline`
- `replay:deterministic-family-validator:state_invariant:candidate`
- `replay:deterministic-family-validator:state_invariant:negative_control`
- guard observation digest `baseline`: `sha256:04520948dd33900436ccd8376459787bd4cccfdfa3122367ecb4b1bbc31d914c`
- guard observation digest `candidate`: `sha256:bb2065b08d972396f5d81fcbff8f5384f44f3e51dc3c2862f2b3e085693150bd`
- guard observation digest `negative_control`: `sha256:627076d924226537e52676b8d1782be013738f7fdb32771442897f1d8049e834`

## Impact (proven, not assumed)
proven by the adjudicated evidence: CausalGuard adjudicated the replayed digests CONFIRMED (confidence 0.85); class-validator decision 'CONFIRMED'

## Severity
medium — justified by the measured evidence: state_invariant adjudicated by CausalGuard on the recorded requests (baseline 200, candidate 200, negative control 409); the severity label is the driver's fixed family policy; CVSS not computed by policy — severity is justified by the measured evidence alone

## Remediation
Validate the business-logic invariant server-side on every transition and refuse a change whose recorded pre-state is outside the allowed set (409): the missing state transition validation is the root cause

## Limitations / Unknowns
limitations: one seeded case on one isolated lab twin; no field performance is claimed in this window (the published card belongs to UM-DR-64A); the evidence is scoped to the engagement's declared assets and identity; replay fidelity outside the recorded digests is unknown; severity is justified by the measured evidence alone (no CVSS by policy); unknowns: see the listed limitations

## Replay Status
`deterministic_replay_ready`
