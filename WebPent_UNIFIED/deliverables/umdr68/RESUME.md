# UM-DR-68 RESUME (2026-12-24)

## THE LAW (read this first)
1. Read from the API first: `python3 -I /home/z/my-project/scripts/gh62.py
   summary`; `scripts/ci_run_clock.py <run>`; the battery via gh53.
2. If wt61/ is gone: the repository is PUBLIC, so an unauthenticated
   `git clone https://github.com/ElgendyMan/WebPent-Unified.git` works
   for reading; then `uv sync --no-install-project --extra dev`, then
   `bash /home/z/my-project/scripts/umdr62_local_gates.sh ""`.
3. Push only through `scripts/umdr64_push_main.sh` (the ritual; the log
   is redacted; both remote URLs reset clean).
4. Append to the register — never rewrite.

## THE BLOCKER (2026-12-23/24) — RESOLVED 2026-12-25
The stored PAT was rejected (401 "Bad credentials") on every
authenticated call; no alternative credential existed. Reads went
through the PUBLIC channel only (scripts/gh_pub.py,
scripts/umdr68_public_reads.py; the anonymous budget is 60
requests/hour per egress IP, and the job-log endpoint answers 403
"Must have admin rights to Repository." to anonymous callers).
On 2026-12-25 a valid PAT was provided in the same file: the two
pending metric reads were taken first-hand (both UNCHANGED), the close
documents were regenerated with the complete evidence, and the close
was published through the ritual in the same session. The episode is
kept here because the public-channel read pattern is the fallback for
any future credential loss.

## THE FIRST STEPS of the next session
1. Read from the API first: `python3 -I /home/z/my-project/scripts/gh62.py
   summary` — the CI run on the close head (the docs-only commit pushed
   right after these documents were regenerated) must be completed
   success; it was read at the close. A red would mean an environment
   problem, not a code one (docs-only) — fix-first anyway.
2. UM-DR-68 is then fully closed. Open the next window from the named
   candidates below.

## The closed state (values from recorded reads)
- WP-1 `de33472`: battery 62 success — juiceshop
  16/0 vs battery 61's
  16/0, zero result regressions.
- Fix `b51ecea`: CI 277 (run id 51281566778) completed success (jobs: g08-inventory success, tests success); the Nightly lab canary run 43 (id 51540998276) success; battery 63 (id 51282135136, schedule at 2026-12-23T08:02:56Z) success (job real-ground success): juiceshop 16/0 206.489s; battery 64 (id 51541414003, schedule at 2026-12-24T08:02:15Z) success (job real-ground success): juiceshop 16/0 259.631s.
- The advisory wiring measured: dormant -> consulted at every decision
  (3 hints proposed, 3 honored); executed selections 3 = 3.

## Next-window candidates (named by the register)
1. UM-DR-60 residual 2 — a first real chain anchor on an authorized
   external target (needs an authorized target; stays named).
2. blind_template_injection — needs a browser channel.
3. Activating a real provider at the wiring point (the bridge is wired;
   injecting a client is a deployment decision).
