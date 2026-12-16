# UM-DR-63 RESUME — the window is CLOSED & VERIFIED (2026-12-16)

## THE LAW (read this first)
1. **Read from the API first** — the sandbox recycles; never trust a
   local tree's memory. `python3 -I /home/z/my-project/scripts/gh62.py
   summary` (CI) and `scripts/umdr63_battery_compare.py <run_id>
   <run_id>` (the battery metrics from the job logs).
2. If `wt61/` is gone: re-clone
   (`git clone <creds from /home/z/my-project/.gitcreds-umdr46>
   github.com/ElgendyMan/WebPent-Unified.git`), then
   `cd WebPent_UNIFIED && uv sync --no-install-project --extra dev`
   (~2 min), then the local gates:
   `bash /home/z/my-project/scripts/umdr62_local_gates.sh ""`.
3. Append to the drift register / close evidence — never rewrite.

## The closed state (every line read from the API on 2026-12-16)
- Close head `6632723`: CI 265 **success**; battery 50 (id
  49646004831) **completed success** — juiceshop 16/
  0 249.708s vs battery 49's 16/
  0 200.707s: zero regressions.
- Repair head fdf5bb0: CI 264 **success** (the semantic BUILD_INFO check).
- Nothing is open for this window.

## The next window (UM-DR-64) — candidates named by the register
The three residuals UM-DR-60 carried forward were not touched by
windows 61–63 (zero mentions in the register after that entry):
1. Bound the free-form headers a declared chain step may carry beyond
   its session and the target's declared bypass signal (a trust
   boundary; provable on the loopback lab).
2. Register campaign candidates in the loop so the live trace's
   loop-level orders are populated (provable on the loopback lab).
3. A first real chain anchor on an external target — needs an
   authorized external target; stays named until one exists.
Plus: `blind_template_injection` needs a browser channel.
