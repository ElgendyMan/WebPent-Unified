# UM-DR-64 RESUME — the window is CLOSED & VERIFIED (2026-12-16)

## THE LAW (read this first)
1. **Read from the API first** — the sandbox recycles; never trust a
   local tree's memory. `python3 -I /home/z/my-project/scripts/gh62.py
   summary` (CI), `scripts/ci_run_clock.py <run>` (a run's clock and
   jobs), `scripts/umdr63_battery_compare.py <run_id> <run_id>` (the
   battery metrics from the job logs).
2. If `wt61/` is gone: re-clone into `wt61/` (the credential is read
   from `/home/z/my-project/.gitcreds-umdr46` — it carries the
   credentialed origin only; append `/ElgendyMan/WebPent-Unified.git`),
   then `cd WebPent_UNIFIED && uv sync --no-install-project --extra dev`
   (~2 min), then the local gates:
   `bash /home/z/my-project/scripts/umdr62_local_gates.sh ""`.
3. Push only through `scripts/umdr64_push_main.sh` (the ritual, a
   redacted log, both remote URLs reset to the clean form).
4. Append to the drift register / close evidence — never rewrite.

## The closed state (every line read from the API on 2026-12-16)
- WP-1 head `10c10f5`: CI 267 **completed success**; battery
  51 (id 49725050816) **completed success** — zero regressions.
- UM-DR-63's post-close head `215c1bd`: CI 266
  **success**.
- The close commit's own CI is read at the next API read.

## The next window (UM-DR-65) — candidates named by the register
1. The same declared-vocabulary bound for a plain hypothesis's explicit
   request specs (UM-DR-64 §7.1: `execute_real_request` still takes
   arbitrary header names there; loopback-lab provable).
2. UM-DR-60 residual 3 — register campaign candidates in the loop so the
   live trace's loop-level orders are populated (loopback-lab provable).
3. UM-DR-60 residual 2 — a first real chain anchor on an external target
   (needs an authorized external target; stays named).
4. `blind_template_injection` — needs a browser channel.
