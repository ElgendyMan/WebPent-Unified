# UM-DR-65 STATUS (2026-12-17)

## The window's state
- WP-1 `b8ada60`: battery 54 **success** (juiceshop 16/0 219.897s vs
  battery 53's 16/0 242.543s — zero regressions, faster by 22.646s);
  CI 269 failed 3 tests (one root) — repaired in `39793b2`.
- Repair head `39793b2`: local gates EXIT=0; pushed through the ritual;
  its CI was in progress at this write — the next session's first API
  read concludes it (fix-first if red).

## What the window delivered
A plain hypothesis's explicit request specs are now name-bounded at the
dispatch point: the caller may carry X-User, X-Forwarded-For,
Content-Type and the hypothesis's DECLARED vocabulary
(header_vocabulary: one session header + at most four bypass signals);
a credential name is admissible when the M4 vault wrote it OR when the
experiment declared it (the JWT families present a bearer by design);
transport framing and CR/LF/NUL values are refused outright; everything
else is refused BY NAME with a blocked record — never dropped. Chain
steps inherit their chain's declaration, so a chain's steps are bounded
by its own declaration on BOTH paths.

Measured: 18 shapes on the real dispatch path — 16 dispatched before,
3 dispatched / 15 blocked by name after. 36 new tests; 108 across the
three bound suites.

## The two repairs (both mid-flight, both law-conforming)
1. The push ritual's topic gate now knows the WP engineering-commit
   class (the fdf5bb0 precedent applied to the ritual itself) — the
   umdr63 window had pushed past it at the cost of three red CI runs;
   this window pushed THROUGH the repaired ritual.
2. CI 269's three failures: the declared-credential law (above).

## Evidence
PLAIN_SPEC_HEADER_BOUND_EVIDENCE.md + EVIDENCE/plain_spec_header_bound
_matrix.{json,md}; CLOSE_EVIDENCE.json.
