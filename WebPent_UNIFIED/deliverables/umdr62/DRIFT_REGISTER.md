# DRIFT_REGISTER — UM-DR-62 (2026-12-14 close)

## Named deviations (all recorded at the close, none silent)

1. **CI 250/252 failed on their own trees.** CI250: the honesty
   gate judged `4a34697` with the OLD narrow rule (the broadened
   rule shipped in `c36c6cf`); CI252: `websockets` was missing from
   the A-01 isolation allowlist. Repairs in `5f50c82` (allowlist +
   SIM105); every head is judged by its own tree; no history
   rewrite (the window's law).
2. **Two sandbox recycles mid-window.** wt61 and scripts/ were
   restored from snapshots; the recovery law (re-clone from origin,
   `uv sync --no-install-project --extra dev`, disk check before
   any suite) applied each time.
3. **The full suite's local runs (3 failed attempts, 4th clean).**
   The named root causes: (a) missing CI env vars — 6290 setup
   errors; (b) `pytest` tmp_path_factory exhausting /tmp during a
   full run — 1851 more, fixed by a dedicated basetemp; (c) the
   basetemp leaked into umdr36_2's subprocess pytest — 2 failures.
   Attempt 5 (clean env, default tmp, /tmp with 1.1G free):
   **10737/10737, failed=0, errors=0, exit 0.** The tree was never
   the defect; CI was green on the same head throughout.
4. **WP-6 needed zero module code.** The measurement named 15
   registered-but-untested pairs; all 15 detected (the module was
   ahead of its tests); the named honest limit: taint inside a
   string literal is invisible to AST analysis. No fix shipped
   because none was measured necessary.
5. **The battery (48) dispatched on main `165a47f` at the close**;
   its number was read from the API at dispatch (the law) and its
   conclusion is read from the API before the window is called
   closed.

## Honesty notes

- The CI 250 failure text blamed `4a34697` with "subject does not
  declare a re-baseline or re-freeze" — read from the API log, not
  guessed.
- All verdict vocabularies in the matrix are the OBSERVED tri-states
  from the labs; no 2xx/101 alone was ever treated as authorization.
