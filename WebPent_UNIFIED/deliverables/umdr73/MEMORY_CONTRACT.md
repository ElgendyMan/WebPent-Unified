# MEMORY_CONTRACT — how window 74 consumes CAMPAIGN_MEMORY.json

**Consumer:** the opening of window 74 (A0 — the unification, the freeze-ritual reduction, the proof protocol, the baseline measurement).

**Order (binding):**
1. read `CAMPAIGN_MEMORY.json` FIRST — `baseline_per_target` (the last measured row per target with its chain to `HARVEST.json` → the evidence file), `named_lessons`, `pending_debts`, `measurement_commands`;
2. then **RE-MEASURE the baseline live from the API** (`measurement_commands`): the memory is a pointer, never a measurement — every number in it is re-read before it is used;
3. the memory's absence at the consumer → the named refusal `memory_absent`: rebuild it from the ledger (the three generators in order: ledger → harvest → anchor → memory) and name the absence in the register.

**The three-kind law:** every field of the memory is one of exactly three — a measured number with its traceability chain (`chain`/`source`), a pointer to evidence (file + sha256), or a named debt (`pending_debts`); a field of none of the three is a construction error and the generator fails closed.

**What the memory is not:** not wishes, not a verdict, not a release — the deterministic lanes alone confirm; the memory carries no finding and no judgement.

**The verdicts it carries at this close:** identity `opt_in_not_dispatched` (no opt-in dispatch after #77; the environment protection_rules `[]`); the anchor `anchor_no_declared_target`.

**Determinism:** the memory regenerated from the same ledger, harvest and judgement is byte-for-byte identical (`tests/test_umdr73_experience_loop.py`).
