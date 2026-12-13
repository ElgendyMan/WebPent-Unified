# RESUME — UM-DR-63 (or the umdr62 tail)

## Read these first (the API, not memory)
1. `python3 -I /home/z/my-project/scripts/gh62.py summary` — CI 255
   (merge head 165a47f) must be green. If not: repair is the FIRST
   act; the window reopens only for that.
2. `gh53.api("/actions/workflows/umdr49_real_battery.yml/runs?per_page=1")`
   — battery 48 (id 49172879946, head 165a47f). Expected: success,
   zero regressions vs 47. Record the comparison in the window's
   close evidence (append, do not rewrite).

## State on disk
- main = `c24a78f` (the umdr62 window fully merged + closed).
- The venv is `uv sync --no-install-project --extra dev` (hardlink);
  full suite needs CI env (LLM_ENABLED=false EMBEDDINGS_OFFLINE=true
  DISABLE_RAG=true AUTH_ENABLED=false FFUF_ENABLED=false
  WEBHOOK_ENABLED=false) + /tmp with >=1G free. NO PYTEST_ADDOPTS
  (it breaks umdr36_2's subprocess pytest — named in the drift
  register).
- The battery dispatch record:
  `/home/z/my-project/worklogs/umdr62/battery_dispatch.json`.

## Next window candidates
See PROGRAM_STATE.md (gadget-chain deserialization, SSTI
rendered-output proof, DOM XSS follow-up only if measured).
