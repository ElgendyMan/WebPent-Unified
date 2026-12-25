# UM-DR-68 STATUS (2026-12-24)

## The window's state
- WP-1 `de33472`: battery 62 **success** (juiceshop
  16/0 268.387s — zero result
  regressions vs battery 61's 16/0;
  0.658s faster; the job-log scan clean).
  CI 276 on this head FAILED at the dependency CVE gate — three
  new advisories, none from this window's code — fixed first.
- Fix head `b51ecea`: **CI 277 (run id 51281566778) completed success (jobs: g08-inventory success, tests success)**; the Nightly lab canary run 43 (id 51540998276) success; battery 63 (id 51282135136, schedule at 2026-12-23T08:02:56Z) success (job real-ground success): juiceshop 16/0 206.489s; battery 64 (id 51541414003, schedule at 2026-12-24T08:02:15Z) success (job real-ground success): juiceshop 16/0 259.631s.
- Result claims: battery 62 vs 61: juiceshop 16/0 = 16/0 (zero result regressions, 0.658s faster); on the fix head battery 63 juiceshop 16/0 206.489s and battery 64 juiceshop 16/0 259.631s — zero result regressions across every battery of the window (62, 63, 64 all juiceshop 16/0).
- Channels: the WP head was read through the authenticated GitHub API
  on 2026-12-23 (the battery's job log read first-hand). The fix head:
  run conclusions, nightly and CI jobs: the public anonymous GitHub API (cache finalised 2026-12-24T21:43:22Z; the stored PAT was rejected 401 on 2026-12-23/24); the batteries' job logs (the metric lines) were read with the RESTORED token on 2026-12-25 (gh53 joblog).
- The rejected-PAT blocker of 2026-12-23/24 is RESOLVED (a valid token
  provided on 2026-12-25): the pending metric reads were taken first-hand
  (both UNCHANGED), these documents were regenerated with the complete
  evidence, and the ritual push follows in the same session.

## What the window delivered
`AdvisorySelectionBridge` reads the loop's bounded context projection
at the campaign's Stage 1 and proposes ONE selection hint for
`research_step`: deterministic-mock by default (the first registered
plan the ledger itself still allows), REAL_API with a client injected
at the wiring point (ids/signatures/cells/verdicts only in the prompt;
fail-closed parsing; the proposed id validated against the projection's
own registered ids; provider failures raise an explicit
REAL_API error). ADVISORY ONLY: the loop honors the hint solely within
its adaptive order; the executed experiment still comes from the
deterministic selector. The live campaign was measured on the
deterministic-mock default (no client configured — injecting one is a
deployment decision); the REAL_API path is covered by the tests
through an injected fake client.

13 new tests on the live campaign path; 82 across the adjacent suites
(umdr67 projection, umdr66 registration, umdr60 rounds+chains, umdr65
header bound). Declared thaw: autonomous_validation_v1.py re-pinned in
the same commit; the new module pinned as a new manifest entry with
its broad handler registered; DR-009 regen 1343 -> 1344 (+21/-20, pin
31 unchanged); BUILD_INFO manifest_digest re-bound.

## Evidence
ADVISORY_BRIDGE_WIRING_EVIDENCE.md,
EVIDENCE/advisory_bridge_wiring_matrix.{json,md}, CLOSE_EVIDENCE.json.
