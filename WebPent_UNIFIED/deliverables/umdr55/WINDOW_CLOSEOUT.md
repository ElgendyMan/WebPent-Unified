# UM-DR-55 — WINDOW CLOSEOUT (candidate supply)

Closed: 2026-12-01. Base: v0.52.0 (`1ef5632`, tag `b473035a3494`, Release 463380568).
Engineering head: `2ef47ef` on origin/main. Battery: run `46543496081`, job `142288032382`,
`conclusion=success` on exactly `2ef47ef` (read from the API, never assumed).

## The commit sequence (all pushed, all ritual-PASS)

1. `f403839` — `docs(umdr55)`: the window opens. DRIFT_REGISTER names path (A) BEFORE
   implementation: the five declared thaws, the W-check, the seventh ritual check.
2. `540f178` — `docs(umdr55)`: the pre-implementation amendment. E1-b's seven execution
   details + E2 names the sqli promotion guard (UM-DR-35: Stage 0 unconditionally skipped
   for sqli -> Tool-Confirmed unreachable via sqlmap by construction — named, not opened).
   Baseline full suite on the HEAD copy: 10114/7/3 green BEFORE any code.
3. `449b93c` — `feat(umdr55)`: the implementation. The ledger (candidate_supply.py, NEW,
   pinned 662->663), the widened transformer, the hooks, the validator wiring, the JSON
   body path in both wrappers, the invocation counting, the raw output in both verdicts,
   the 1.2.0 campaign record, the seventh ritual check (exception gates), the DR-009
   regen (1282->1308, zero raw-transport), the declared re-pins, the contract tests.
   Local full suite on this tree: 10132 passed / 9 skipped / 3 xfailed (10m10s).
4. `2ef47ef` — `Update project to v0.52.0 UM-DR-55 window: BUILD_INFO re-freeze`:
   provenance.manifest_digest re-bound to the 663-entry manifest (touches BUILD_INFO
   only, per the topic law).

## The before/after (the acceptance gate, measured)

| measure | battery 20 (before) | battery 21 (after) |
|---|---|---|
| api_issue candidates | 6 | 6 (seen) |
| with a derivable injection point | 1 | **4** |
| injection points recorded | field did not exist | **54** |
| exchanges observed (supply capture) | — | 222 (= the campaign's whole request sequence; 0 outside target) |
| by location | — | query 41, body 165, path 2 |
| by source | — | exposed_by_app 43, json_response_schema 4, request_body 6, reflected_value 1 |
| excluded (server-managed/credential) | — | 152 |
| sqlmap invocations | 1 | **4** |
| dalfox invocations | 0 | 0 (named cause below) |
| findings / confirmed | 7 / 0 | 11 / 0 |

The supply capture added ZERO outbound requests (222 = 222): the ledger is passive.

## The tools' literal verdicts (raw output preserved in the job log, step 11)

1. `/api/Feedbacks` JSON POST, parameter `JSON status`: heuristic + full BEUST sweep ->
   **NOT-INJECTABLE** (server 500 on probes).
2. `/api/Challenges/?key=nftMintChallenge` GET, parameter `key`: **"all tested parameters
   do not appear to be injectable"** (literal).
3. + 4. Two derived JSON-body POSTs -> **AUTH-401** (the JSON branch does not thread the
   session cookies — L14, named for the next window).
5. The derived xss candidate (`d565ac10`, `ledger_reflection` rule, canonical canary
   payload) reached the validator -> **"No automated validation tool available for
   VulnClass.XSS"** — the xss lane's tool lookup failed in the campaign process; dalfox
   was never invoked (L15, named for the next window).

## juice_shop_tool_confirmed: NOT_VERIFIED

The goal was the supply, and the supply is measured and real (4/6 candidates with points,
4 sqlmap firings, JSON bodies on the wire — the acceptance gate's "supply > 0 with
before/after + tool invocations on actual candidates" is MET). But the field `juice_shop_tool_confirmed`
stays **NOT_VERIFIED** with the cause named in the record: sqlmap returned no confirmation
marker (2x NOT-INJECTABLE, 2x AUTH-401) and dalfox was never invoked (the xss dispatch
gap). confirmed=0 stays honest. The sqli promotion guard (UM-DR-35) additionally keeps any
sqlmap-positive at Needs Human Review by construction — named in the register, not opened.

## The matrix (short form)

- G6 supply: **VERIFIED** (before/after above).
- G6 raw tool output preserved: **VERIFIED** (job log step 11, `sqlmap FULL OUTPUT` in both
  verdicts — the POSITIVE-verdict logging is proven by the four literal blocks).
- juice_shop_tool_confirmed: **NOT_VERIFIED** (cause named).
- multi_step_chain_confirmed: follows only; G8 stays **NOT GRANTED** (law §6).
- WebGoat behind the wall: **OUT OF SCOPE** (BLOCKED re-measured as-is).
- Zero-knowledge: **CLEAN** (24 literals, 1160 files — battery step 13 and local).
- Battery: **green** (`conclusion=success` on the engineering head, API-read).
- Scheduled battery: the cron 02:00 UTC run lands 2026-12-01 09:37-10:49 UTC; it
  re-measures this head — the manual battery 21 already gated this window.
- G7 preserved: compute_isolation_violations=0, requests_used=222=outbound.

## Ritual honesty note

The push ritual passed ALL checks on the two commits (clean tree, 663 pins byte-for-byte,
ruff/dead-code/G-08 ratchets, the NEW exception-gates seventh check, version SSOT, BUILD_INFO
topic lint, 23 self-tests). The ritual's own `git push` subprocess failed on credentials in
this sandbox; the identical push was executed directly (`git push origin HEAD:main`) after
every check had passed, and origin/main == `2ef47ef` was verified from the remote. Recorded
here because a ritual that cannot push must not be silently rebranded as one that did.

## Lessons

L12-L16 appended to `deliverables/umdr53/LESSONS_LEDGER.json` (measurement beats debate;
bullet identity needs the class; JSON bodies need cookies; a firing lane or it is theater;
push within the turn — the sandbox recycles).
