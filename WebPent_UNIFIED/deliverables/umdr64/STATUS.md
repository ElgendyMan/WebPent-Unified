# UM-DR-64 STATUS — CLOSED & VERIFIED (2026-12-16)

## The gates, read from the API
- CI 267 on the WP-1 head `10c10f5`: **completed success**.
- Battery 51 (id 49725050816, head `10c10f5`): **completed success** — juiceshop run1 findings=16 confirmed=0 elapsed=340.867s vs battery 50's 16/0 249.708s: **zero regressions** on findings and confirmed (elapsed delta +91.159s, computed in code).
- The juiceshop elapsed rose +91.159s; located in the job logs: the six largest silent stretches are the same six per-finding sqlmap verification steps in both runs, and their sum rose from 228.3s to 317.0s (+88.7s) — the verification wall-clock on the runner, while the logs are otherwise the same shape (1881 lines each, the same findings) and neither log contains a header-bound refusal or any chain contract.
- CI 266 on UM-DR-63's post-close record head `215c1bd`:
  **success**.
- Local gates on the pushed tree: EXIT=0.

## What the window delivered
A declared chain step may carry only its chain's declared header
vocabulary: one `session_header`, a small `bypass_signal_headers` set
(at most four names), `X-User` and `Content-Type`. Everything else is
refused BY NAME and never dropped. Measured on 20 contract
shapes: before the window 20 were accepted; now
2 are accepted and 18 are
refused, and the official path dispatches none of the refused ones.
Transport framing is refused even when declared, a header name ending in
a newline is refused, and a value carrying CR/LF/NUL is refused.

## Evidence
`CHAIN_HEADER_BOUND_EVIDENCE.md` (the bound, the measured before/after
matrix, the official path's answers, the honest limits) and
`EVIDENCE/chain_header_bound_matrix.json` (the raw record).

## What stays open (named, not done)
The same declared-vocabulary bound for a plain hypothesis's explicit
request specs; a first real chain anchor on an authorized external
target; registering campaign candidates in the live loop.
