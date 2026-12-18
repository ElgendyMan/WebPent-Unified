# UM-DR-67 PROGRAM STATE (2026-12-18)

- Window UM-DR-67 (the registered-candidates projection) is CLOSED:
  battery 57 success (zero result regressions, faster by 10.040s), CI
  read from the API at the close (see CLOSE_EVIDENCE.json).
- Version: v0.59.0 (no release; one declared same-commit re-pin:
  research_loop.py).
- The loop's advisory context now states what is registered and what
  the ledger allows (bounded, secrets-clean, advisory only).
- Carried forward: the external chain anchor; blind_template_injection;
  wiring a model into the loop's advisory step.
