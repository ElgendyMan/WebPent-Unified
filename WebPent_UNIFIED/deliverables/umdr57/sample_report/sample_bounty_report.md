# [broken_access_control (verification, not a vulnerability claim)] webgoat-authwall-b2_1-battery33 on http://127.0.0.1:8080/WebGoat (the pinned image)

- **Bundle:** `proof_bundle_62516bb5d5be4d5792e5244243314d67` (seal `sha256:17d286127…`)
- **Engagement:** `umdr57-lab-closing`

## Type / Root Cause
broken_access_control (verification, not a vulnerability claim)

## Affected Asset
http://127.0.0.1:8080/WebGoat (the pinned image)

## Preconditions
the pinned WebGoat image (digest-verified by the battery), the engagement's sealed Scope Manifest, and the lab's own register+login features (no bypass)

## Identity / Role
the lab's own synthetic identity, created through the public registration feature (owner-controlled; the session values never leave the transport)

## Steps to Reproduce (within authorization)
see the bundle's recorded request/response digests and evidence references — replay stays within the engagement's authorization (the sealed Scope Manifest)

## Expected vs Actual
expected: the access control holds for this identity; actual as adjudicated: MEASURED (not a CausalGuard confirmation)

## Baseline / Negative Control
baseline digest not_recorded; negative control digest not_recorded

## Evidence References
- `deliverables/umdr57/FIELD_CAMPAIGN_RECORDS/battery_run33/run_files/webgoat_authwall.json`
- `deliverables/umdr57/FIELD_CAMPAIGN_RECORDS/battery_run33/run_files/juiceshop_run1.json`

## Impact (proven, not assumed)
NOT proven by the current evidence: the bundle's adjudication records CausalGuard decision 'not_recorded' and validator verdict 'MEASURED (not a CausalGuard confirmation)' — the impact is stated as measured, never assumed

## Severity
MEASURED (not a CausalGuard confirmation) — justified by the measured evidence alone; CVSS not computed by policy — severity is justified by the measured evidence alone

## Remediation
remediation guidance follows the confirmed root cause — see the type field; guidance is advisory until the vendor confirms

## Limitations / Unknowns
limitations: the evidence is scoped to the engagement's declared assets and identity; unknowns: replay fidelity outside the recorded digests

## Replay Status
`deterministic_replay_ready`

---

> this export is a file on disk, produced with default redaction; it is NOT an approval and nothing was sent anywhere — the human alone decides what happens next (section 18)
