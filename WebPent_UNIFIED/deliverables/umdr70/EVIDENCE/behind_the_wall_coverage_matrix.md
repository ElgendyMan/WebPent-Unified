# Behind-the-wall coverage matrix — UM-DR-70 (closed 2026-12-25; readings 2026-12-27)

Source head `ed8b0410e2e341929734bd48a7f4cecddea40daa` (WP-1); the close is docs-only. Measured on WebGoat v2026.4 jar (sha256 846dd1d60692558fcab42627e561db2dd22d49fed1eeac68b6cbea088bf13e00) on http://127.0.0.1:8080 — NOT the battery image (v2026.5 by digest). JDK Temurin 25.0.5.1+2; sqlmap 1.10.11 + dalfox 3.3.0 on PATH (both UNINVOKED in these rows: 0 calls); katana absent locally -> bounded HTTP fallback. WP-2 measured 2026-12-25T12:37:58Z; the CI/battery artifacts read 2026-12-27.
Raw-evidence manifest (sha256 per file): `behind_the_wall_coverage_matrix.json` -> `raw_evidence_manifest` (the three raw WP-2 records + `run_files/summary.json`, the derived index); battery rows and per-record sha256: `battery_rows.json`.

| row | channel 69 | identity status cause | provisioned cause (login candidates) | points | candidates | bridge reasons | tool calls | identity-material hits |
|---|---|---|---|---|---|---|---|---|
| `off` | OFF (no identity file) | registration_endpoint_not_discovered | None (0) | 46 | 0 | {"no_form_surface_recorded": 1} | {"sqlmap": 0, "dalfox": 0} | 0 |
| `on` | lit for the single request — temporary identity file, deleted | registration_endpoint_not_discovered | login_endpoint_not_discovered (0) | 46 | 0 | {"no_form_surface_recorded": 1} | {"sqlmap": 0, "dalfox": 0} | 0 |
| `wrong` | lit — temporary identity file, deleted, WRONG password | registration_endpoint_not_discovered | login_endpoint_not_discovered (0) | 46 | 0 | {"no_form_surface_recorded": 1} | {"sqlmap": 0, "dalfox": 0} | 0 |

Before → after: **0 candidates (battery 66; the local off row: 46 points -> 0 candidates) → 46 points -> 0 candidates** — the target (0 → N, N > 0) is NOT met; the gap is NAMED: provisioned_attempt BLOCKED `login_endpoint_not_discovered` (login candidates discovered: 0).

## Battery rows (read first-hand from the downloaded artifacts 2026-12-27)

| battery | run | head | event | artifact | juiceshop (findings/confirmed) | webgoat pts → cand | dvwa pts → cand |
|---|---|---|---|---|---|---|---|
| 66 | `51758875363` | cf01276 | workflow_dispatch | 17838051857 (359716 B) | 16/0 (69 pts → 5 cand; sqlmap 7 + dalfox 3, 10 Pending) | 46 → 0 | 49 → 0 |
| 67 | `51786768861` | ed8b041 | workflow_dispatch | 17849581080 (360275 B) | 16/0 (69 pts → 5 cand; sqlmap 7 + dalfox 3, 10 Pending) | 46 → 0 | 49 → 0 |
| 68 | `51918600071` | ed8b041 | schedule | 17900558845 (360250 B) | 16/0 (69 pts → 5 cand; sqlmap 7 + dalfox 3, 10 Pending) | 46 → 0 | 49 → 0 |
| 69 | `52078239872` | ed8b041 | schedule | 17963802117 (359836 B) | 16/0 (69 pts → 5 cand; sqlmap 7 + dalfox 3, 10 Pending) | 46 → 0 | 49 → 0 |
| 70 | `52261963696` | 57b829f | schedule | 18037430839 (360240 B) | 16/0 (69 pts → 5 cand; sqlmap 7 + dalfox 3, 10 Pending) | 46 → 0 | 49 → 0 |
| 71 | `52486220460` | 57b829f | schedule | 18130700801 (359776 B) | 16/0 (69 pts → 5 cand; sqlmap 7 + dalfox 3, 10 Pending) | 46 → 0 | 49 → 0 |
| 72 | `52715065191` | 57b829f | schedule | 18225228805 (360301 B) | 16/0 (69 pts → 5 cand; sqlmap 7 + dalfox 3, 10 Pending) | 46 → 0 | 49 → 0 |

Zero result regressions: juiceshop 16/0 on every battery; webgoat 46 → 0 and dvwa 49 → 0 on every battery. Battery 67's bridge reasons (in the record 1.4.0): webgoat `no_form_surface_recorded`; dvwa surfaces 2 → `no_authenticated_campaign_session`; juiceshop `no_form_surface_recorded`.
CI #281 (run 51785820035, event push, head `ed8b041`): **success** — g08-inventory and tests (27 steps) both success. Job-log identity-material scan: 0 hits in b67/b68/b69 and both CI logs. B2.1 authwall (battery 67): wall_enforced, anonymous 4/4 denied, authenticated 3/4 served, verdict VERIFIED (behind the wall measured with the lab's own legal session).

## The close head (57b829f) — read first-hand 2026-12-30

CI #282 (run 52168797283, event push, head 57b829f — the docs-only close): **success** — tests (job 161318753666) and g08-inventory (job 161318754000) both success; read first-hand to the conclusion on 2026-12-30 (the close commit cannot carry its own head's reading).
The scheduled batteries on the close head 57b829f — #70 (run 52261963696, 2026-12-28), #71 (run 52486220460, 2026-12-29), #72 (run 52715065191, 2026-12-30) — success, their artifacts downloaded and read first-hand: juiceshop 16/0 (69 points → 5 candidates; sqlmap 7 + dalfox 3; 10 verdicts all Pending and det=False: 9 tool_no_marker + 1 auth_required), webgoat 46 → 0, dvwa 49 → 0 — identical to batteries 66–69; job-log identity-material scan 0 hits (1910/1824/1915 lines, 6 masked each); B2.1 authwall VERIFIED (anonymous 4/4 denied, authenticated 3/4 served). Zero regressions across every battery of the window on both heads.
