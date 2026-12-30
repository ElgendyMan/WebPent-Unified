# The provisioned-login matrix — UM-DR-71 (measured 2026-12-30)

Source head `214ac45` (WP-1, pushed via the ritual). Lab: WebGoat v2026.4 jar (sha256 846dd1d60692558fcab42627e561db2dd22d49fed1eeac68b6cbea088bf13e00) on http://127.0.0.1:8080, JDK Temurin 25.0.5.1+2; sqlmap 1.10.11 + dalfox 3.3.0 on PATH; the battery's own campaign command (LLM off). The lab identity: registered through the lab's OWN registration contract (302); a temporary identity file (deleted in `finally`; identity-material hits 0 in every campaign record and log — the lab's own stdout is not a record).

| row | url | channel 69 | identity | identity cause | provisioned cause | points | candidates | tools | surfaces → carriers |
|---|---|---|---|---|---|---|---|---|---|
| `off` | http://127.0.0.1:8080 | OFF (no identity file) | BLOCKED | registration_endpoint_not_discovered | — | 46 | 0 | {"sqlmap": 0, "dalfox": 0} | 0 → 0 |
| `on` | http://127.0.0.1:8080 | lit | ACQUIRED | provisioned_legal_login | — | 48 | 0 | {"sqlmap": 0, "dalfox": 0} | 0 → 0 |
| `wrong` | http://127.0.0.1:8080 | lit | BLOCKED | registration_endpoint_not_discovered | provisioned_login_failed:login_refused_302 | 48 | 0 | {"sqlmap": 0, "dalfox": 0} | 0 → 0 |
| `off_entry` | http://127.0.0.1:8080/WebGoat | OFF (no identity file) | BLOCKED | registration_refused_302 | — | 60 | 0 | {"sqlmap": 0, "dalfox": 0} | 2 → 0 |
| `on_entry` | http://127.0.0.1:8080/WebGoat | lit | ACQUIRED | provisioned_legal_login | — | 50 | 2 | {"sqlmap": 2, "dalfox": 0} | 2 → 2 |
| `wrong_entry` | http://127.0.0.1:8080/WebGoat | lit | BLOCKED | registration_refused_302 | provisioned_login_failed:login_refused_200 | 61 | 0 | {"sqlmap": 0, "dalfox": 0} | 2 → 0 |

**Before → after (the exit gate's 0 → N):** `off_entry` (the same target, the channel OFF): 2 recorded form surfaces → 0 candidates (`no_authenticated_campaign_session`) → `on_entry`: 50 points → **2 candidates** — the session ACQUIRED through the operator's declared endpoint form-encoded, the bridge carried 2 surfaces (2 carriers), sqlmap invoked 2× and judged every derived candidate (`username` and `email` on POST /WebGoat/login) — both verdicts **Pending `tool_no_marker`** (the honest non-confirmation; the deterministic lane unchanged).

The `on` row (the battery's own bare-root URL): the session ACQUIRED (the wall OPENS — the window's core fix measured) but the crawl from the 404 root records no surfaces → 0 candidates — the honest row that the battery's URL shape alone is not enough. The `wrong`/`wrong_entry` rows: every candidate's refusal named (`login_refused_302` — the PRG redirect-back rule; the full attempts recorded in `login_attempts`).

**The named next gap:** the behind-the-wall LESSON surfaces remain unreached by the crawl — the lab's authenticated landing (`/WebGoat/`) answers a JSON 404 (the crawl's dead end); the lesson pages live unlinked from the crawl's reached pages. The measured candidates came from the door's own login surface carried behind the acquired session. Carrying the crawl behind the wall (the lesson-menu surface or a browser channel) is window 72's named candidate.

## The battery (read first-hand from the run's evidence artifact)

| battery | run | head | event | juiceshop | webgoat pts → cand | dvwa pts → cand |
|---|---|---|---|---|---|---|
| 73 | `52849843615` | 214ac45 | workflow_dispatch | 16/0 (69 pts → 5 cand; sqlmap 7 + dalfox 3, 10 Pending) | 46 → 0 | 49 → 0 |

Zero result regressions against battery 72 (juiceshop 16/0, webgoat 46 → 0, dvwa 49 → 0 — the channel OFF in the battery, the unchanged default path). The bridge's own measurement in the battery record: webgoat `no_form_surface_recorded` (the bare root), dvwa surfaces 2 → `no_authenticated_campaign_session` — the honest refusals unchanged.
