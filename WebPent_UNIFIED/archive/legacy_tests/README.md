# archive/legacy_tests — reference-only test modules

Files here are kept for REFERENCE only. They are not collected by
pytest (the collection root is `tests/`) and nothing imports them.

| File | Moved on | Why |
| --- | --- | --- |
| `test_lessons_learning_loop.py` | 2026-12-04, UM-DR-58 | The v4-era lessons subsystem was deliberately removed in the 0.29.0 G-1 deletion window; the module had been skipped at collection since the unified merge (2026-11-02). A module-level skip is a collection-phase report that pytest folds into the terminal "skipped" count, so the full-suite accounting equation (`collected == executed + deselected`) could never hold — the 10,206/10,207 record of window 57. Moving it out of the collection path removes the report without running or deleting a single test (it contributed zero collected items before and after). Guard: `tests/test_umdr58_evidence_accounting.py::test_no_test_module_skips_at_collection`. |
