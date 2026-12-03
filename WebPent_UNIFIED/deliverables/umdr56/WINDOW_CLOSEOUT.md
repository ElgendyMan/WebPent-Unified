# UM-DR-56 — WINDOW CLOSEOUT (the L14/L15 closure)

Closed: 2026-12-03. Base: v0.53.0 (`740b2f5`, tag object `6de2cff97163`, Release 464380556).
Engineering head: `291efea` on origin/main; BUILD_INFO re-freeze head `7ac0d1a`; evidence head
`0a426e1`. Battery: run `46705037610`, job `142848726248`, `conclusion=success` on exactly
`7ac0d1a` (read from the API, never assumed). Scheduled waves: #23 (`46713610006`) and #24
(`46996076025`), both `event=schedule` / `conclusion=success` on `0a426e1` — read from the
API at closeout, whatever their state was.

## The commit sequence (all on origin/main)

1. `7b75b61` — `docs(umdr56)`: the window opens. The register names the two root causes
   BEFORE implementation: L14 (the observed session never reaches the tool — the blind
   campaign carries no session and the ledger dropped the cookie values) and L15 (the xss
   twin stores the raw enum member, so the campaign's tool lookup returns None). Baseline
   full suite on the HEAD copy before any window code: 10134 passed / 7 skipped / 3 xfailed
   (17m28s).
2. `291efea` — `feat(umdr56)`: the implementation. Three declared thaws re-pinned in the
   same commit (663 -> 663, verify=OK), the DR-009 inventory regenerated (1308 -> 1308; the
   unapproved-transport pin unchanged 29 -> 29), and the contract tests
   (`tests/test_umdr56_l14_l15_closure.py`, 6 tests — the only test file the window adds).
   The targeted suites on this tree: 694/694 green.
3. `7ac0d1a` — `Update project to v0.53.0 UM-DR-56 window: BUILD_INFO re-freeze`:
   `provenance.manifest_digest` re-bound to the 663-entry manifest (`20e0b9a5` -> `571f2d58`),
   touching BUILD_INFO only. CI 171 (run `46704846775`) green on this head.
4. `0a426e1` — `docs(umdr56)`: the battery-22 field evidence (`pipeline/`, `run_files/` and
   the raw job log — its evidence-allowlist entry in the SAME commit). CI 172
   (run `46707078053`) green on this head.
5. The closeout commit — this file, `FINAL_ACCEPTANCE_MATRIX.json`, the register's closeout
   section and lessons L17-L20.

## The before/after (the acceptance gate, measured)

Source: `deliverables/umdr55/FIELD_CAMPAIGN_RECORDS/battery_run21/run_files/juiceshop_run1.json`
(before) and `deliverables/umdr56/FIELD_CAMPAIGN_RECORDS/battery_run22/run_files/juiceshop_run1.json`
(after), both schema `umdr49-real-campaign/1.2.0`.

| measure | battery 21 (before) | battery 22 (after) |
|---|---|---|
| api_issue candidates | 6 (seen) | 6 (seen) |
| with a derivable injection point | 4 | 4 |
| injection points recorded | 54 | 54 |
| exchanges observed (supply capture) | 222 (0 outside target) | 225 (0 outside target) |
| observations recorded | 208 | 209 |
| by location | query 41, body 165, cookie 0, header 0, path 2 | query 41, body 165, cookie 0, header **1**, path 2 |
| by source | exposed_by_app 43, json_response_schema 4, request_body 6, reflected_value 1 | unchanged |
| excluded (server-managed/credential) | 152 | 152 |
| sqlmap invocations | 4 | 4 |
| dalfox invocations | 0 | **1** |
| tool verdicts recorded | **0** (`tool_verdicts: []`) | **5** (4 sqlmap + 1 dalfox) |
| requests_used = requests_outbound | 222 = 222 | 225 = 225 |
| phase costs (requests, duration) | network 216 (3.45s), validator 6 (55.04s), replay 0, compute 0 | network 216 (2.573s), validator 9 (44.85s), replay 0, compute 0 |
| compute_isolation_violations | 0 | 0 |
| findings / confirmed | 11 / 0 | 11 / 0 |

The three added requests are measured and explained by the code: the xss candidate now
reaches Stage 0, whose differential is baseline + payload + independent negative control
(`agent.py:755`) through the safe transport — so the validator phase counts 6 -> 9 while
the network phase stays at 216. The session thread itself adds no request (the tools are
subprocesses), and the transport equality holds as before: 225 = 225.

## The tools' literal verdicts (raw output preserved in `campaigns.txt`)

1. sqlmap, GET `/api/Challenges/?key=nftMintChallenge`, parameter `key`
   (`recorded_injection_point` rule, finding `69b4dd80`) -> **"all tested parameters do not
   appear to be injectable"** (literal, `campaigns.txt:295`) -> `tool_no_marker`.
2. sqlmap, POST `/api/Feedbacks` (JSON body, parameter `status`, finding `add42b69`) ->
   the same not-injectable literal (`campaigns.txt:147`; the server answered 500 on the
   probes, `campaigns.txt:28`) -> `tool_no_marker`.
3. sqlmap, POST `/api/Challenges/?key=nftMintChallenge` (JSON body, parameter `status`,
   finding `7b6a4f0f`) -> **"not authorized, try to provide right HTTP authentication type
   and valid credentials (401)"** (literal, `campaigns.txt:316`) -> `auth_required`,
   `auth_cause=no_observed_session`.
4. sqlmap, POST `/api/Recycles` (JSON body, parameter `status`, finding `99eb29f4`) -> the
   same 401 literal (`campaigns.txt:364`) -> `auth_required`,
   `auth_cause=no_observed_session`.
5. dalfox 3.3.0, GET `/api/Challenges/?key=nftMintChallenge`, parameter `key`
   (`ledger_reflection` rule, the canonical canary payload, finding `de45f189`) -> raw JSON
   verdict: `"findings": []`, `"findings_count": 0`, `"status": "clean"`,
   `scan_duration_ms` 1255, `total_requests` 170 (`campaigns.txt:323 ff.`) ->
   `tool_no_marker`.

Every verdict is a record field (`tool_verdicts`, 5 entries) carrying `deterministic_marker`,
`confidence_level`, `promotion_guard_reason`, `validation_failure_reason` and `auth_cause`.

## juice_shop_tool_confirmed: NOT_VERIFIED

The two causes window 55 named are closed by measurement: dalfox fires (0 -> 1) and the
401s carry their named cause. But no tool returned a confirmation marker on this field, so
`juice_shop_tool_confirmed` stays **NOT_VERIFIED** and `confirmed=0` stays honest. The cause
is named in the tools' own literal verdicts: dalfox adjudicated the reflected parameter
clean and sqlmap adjudicated its parameters not injectable (2x) or behind authentication
(2x). The remaining gap belongs to the TEST SURFACE — the blind campaign, which carries no
credentials, finds nothing on this application that its tools can confirm — not to the
supply (4/6 candidates with injection points, 54 points recorded, both tools firing).
`multi_step_chain_confirmed` follows the first confirmation, and G8 stays **NOT GRANTED**
by the letter of §6.

## The three register entries, each with its measured outcome

- **E1 — L14, the session thread.** The threading mechanism already existed end to end; the
  blind campaign simply has no session (`by_location.cookie = 0`; juice-shop is
  token-based), and the ledger had dropped the observed exchange's cookie values. The
  ledger now records them in-process only — never in the snapshot, so the zero-knowledge
  gate stays CLEAN (24 literals, 1160 files) — and the validator threads the observed
  session first, the campaign state's session as the fallback. Measured on this field:
  every `auth_required` verdict carries `auth_cause=no_observed_session` (2x). The 401 is
  the server's true answer to an anonymous request, not a threading failure.
  `session_threaded_server_rejected` is the other named value; it was not observed on this
  token-based field, and is covered by the contract tests.
- **E2 — L15, dalfox fires.** The xss twin was built with `model_copy(update=...)`, which
  does not run pydantic validators, so it stored the raw enum member and
  `str(finding.vuln_class)` was `"VulnClass.XSS"`; the registry lookup returned None and
  the fail-closed "No automated validation tool available" branch fired (battery-21
  `campaigns.txt:323`). The twin now stores the plain string `"xss"`, exactly like every
  constructor-built finding. Measured on the ground: dalfox 0 -> 1 with its raw verdict
  preserved.
- **E3 — the tool verdict as an independent field.** Battery 21 recorded four sqlmap
  invocations and zero verdicts: the not-confirmed branch never set `validator_tool`.
  It now records the tool and `deterministic_marker=False` with the failure reason.
  Measured: `tool_verdicts` 0 -> 5.

## The scheduled waves (read from the API at closeout, whatever the state)

- **The 2026-12-01 wave (#23, run `46713610006`)** was absent at the opening W-check
  (16:37Z) — recorded as an honest absent-state, neither a presumed success nor an
  invented failure. It landed at 18:20:39Z, 16h20m39s after the 02:00 UTC cron:
  `event=schedule`, `conclusion=success` on `0a426e1`.
- **The 2026-12-02 wave (#24, run `46996076025`, job `143875723951`)** was absent at every
  poll from 09:34:12Z through 10:39:57Z (the latest run stayed #23), and no reading was
  taken between 10:39:57Z and 00:53:42Z the next day. It landed at 23:35:56Z, 21h35m56s
  after the cron — far past the 12:00 UTC ceiling: `event=schedule`,
  `conclusion=success` on `0a426e1`. It re-measured the window's evidence head:
  `candidates=6 with_injection_points=4 injection_points=54
  tool_invocations={'sqlmap': 4, 'dalfox': 1} verdicts=5`, juice-shop 11 findings / 0
  confirmed, WebGoat 0 behind the enforced wall, DVWA 0, zero-knowledge CLEAN.
- **Calibration.** The L9 distribution (7h37m-8h49m over four days) did not hold for these
  two waves. A wait ceiling is a reporting deadline for the monitor, never proof that a
  wave will not land (L20).

## The matrix (short form)

- G6 field: **PARTIAL** — the two named causes closed by measurement;
  `juice_shop_tool_confirmed` and `multi_step_chain_confirmed` **NOT_VERIFIED** (cause
  named in the tools' literal verdicts); `webgoat_behind_auth_wall` **BLOCKED**
  (re-measured: `wall_enforced=true`, anonymous denied 4/4, no session cookie issued);
  `dvwa` **VERIFIED** by evidence (115 requests, 0 findings, blind behind the login);
  `redirect_scope_bypass_2of2` **VERIFIED** (preserved, its test untouched).
- G7 measurement: **VERIFIED** (preserved, re-measured) — 225 = 225,
  `compute_isolation_violations=0` in all three campaigns.
- G8 ultimate: **NOT GRANTED** (law §6).
- Zero-knowledge: **CLEAN** (24 forbidden literals across 1160 files — the battery gate,
  re-run locally at closeout).
- Battery: **green** (`conclusion=success` on `7ac0d1a`, API-read).
- CI: **green** on `7ac0d1a` (171) and `0a426e1` (172), API-read.

## Lessons

L17-L20 appended to `deliverables/umdr53/LESSONS_LEDGER.json`: `model_copy` bypasses
validators, so assert on the stored representation and on reachability, not on value
equality; read the disk before every full wing (the sandbox disk filled to 100%, and a
fresh clone plus the CI sync alone takes it to 93%); a raw evidence log is admissible only
with its allowlist entry in the same commit; and a scheduled-run wait ceiling is a
reporting deadline, never proof of absence.
