# UM-DR-66 — the loop-candidate registration, measured before/after

Engine at head `c07a7db` · the live campaign path (run_campaign) against a loopback lab · pool of 3 plain hypotheses, max 6 decisions.

| measure | before (register_candidate a no-op) | after (the round registers) |
| --- | --- | --- |
| `decisions` | 3 | 3 |
| `decisions_with_populated_loop_orders` | 0 | 3 |
| `distinct_plan_ids_in_loop_orders` | 0 | 3 |
| `loop_candidates_registered` | 0 | 3 |
