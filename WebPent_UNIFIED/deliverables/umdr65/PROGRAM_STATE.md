# UM-DR-65 PROGRAM STATE (2026-12-17)

- Window UM-DR-65 (the plain-spec header bound) is CLOSED pending the
  repair head's CI read: WP-1 `b8ada60` battery-green, CI repaired in
  `39793b2` (local gates EXIT=0, pushed through the ritual).
- Version: v0.59.0 (no release; three declared same-commit re-pins:
  autonomous_validation_v1.py, campaign_rounds.py, jwt_analyzer.py).
- The bound: PLAIN_SPEC_HEADER_BOUND_EVIDENCE.md.
- The ritual now knows the WP engineering-commit class (semantic
  manifest-diff rule) — no window needs to push past it again.
- Carried forward: the live-loop candidate registration; the external
  chain anchor; blind_template_injection.
