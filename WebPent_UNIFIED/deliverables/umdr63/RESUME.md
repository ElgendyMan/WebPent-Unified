# UM-DR-63 RESUME (2026-12-15, mid-window checkpoint)

## THE LAW (read this first)
1. **Read from the API first** — the sandbox recycles; never trust a
   local tree's memory. `python3 -I /home/z/my-project/scripts/gh62.py
   summary` (CI) and `gh53.py` (the battery workflow). If CI on any
   head of this window is red, the next session's first act is the
   repair — no new work.
2. If `wt61/` is gone: re-clone
   (`git clone <creds from /home/z/my-project/.gitcreds-umdr46>
   github.com/ElgendyMan/WebPent-Unified.git`), then
   `cd WebPent_UNIFIED && uv sync --no-install-project --extra dev`
   (~2 min), then run the local gates:
   `bash /home/z/my-project/scripts/umdr62_local_gates.sh ""`.
3. Append to the drift register / close evidence — never rewrite.

## Where the window stands
- **WP-2 landed and green locally** (`26b6d82`): the two
  OAST-adjacent families measured (matrix:
  `deliverables/umdr63/OAST_ADJACENT_FAMILY_MATRIX.md`); docs commit
  `b3a0d2f` (matrix + program state) on top.
- Local gates EXIT=0 BEFORE the push; umdr63 tests 9/9; adjacent
  umdr61+oast suites 43/43.
- **CI 261 (26b6d82) and CI 262 (b3a0d2f) were in flight** when this
  checkpoint was written — their conclusions must be read from the
  API, not assumed.

## CLOSE UPDATE (2026-12-15, same day)
- CI 264 on the repair head fdf5bb0: **completed success** (API).
- The window is CLOSED. CLOSE_EVIDENCE.json + the close drift entry
  are in this push. The ONLY open item for a follow-up session: read
  the window-head battery run from the API if the close push triggered
  one (workflow umdr49_real_battery.yml, last known: battery 49 on
  095f713 completed success), then append the comparison row.

## (pre-close) What remains for the close
1. Read CI 261/262 from the API. If red: fix-first (the honesty
   gate's WP class knows `feat(umdr63): WP-2 ...` subjects in both
   the direct walk and the merge carry — the umdr62 repair
   guarantees it).
2. The battery read at close (workflow `umdr49_real_battery.yml`;
   compare vs battery 48: 16/0 229.8s).
3. Append the close drift entry; write CLOSE_EVIDENCE.json; update
   PROGRAM_STATE to the close; mirror everything to
   /home/z/my-project/download/umdr63/.

## Key facts for the repair (if needed)
- The two thawed files are re-pinned in frozen_modules.sha256 in the
  SAME commit (26b6d82) — the frozen gate must see byte-identity, no
  thaw-set entry was added (the same-commit re-pin convention).
- BUILD_INFO.manifest_digest was re-bound by that commit (the WP
  engineering class; only manifest_digest + manifest_digest_note
  changed).
- DR-009: scripts/umdr63_regen_direct_io_inventory.py (+1/-1 line
  shift, pin 31).
- Ruff ratchet is exactly at baseline 8123 — any new finding needs
  fixing, not re-baselining.
