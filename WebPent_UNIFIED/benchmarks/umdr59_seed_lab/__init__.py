"""UM-DR-59 seeded engineering-verification lab.

Versioned, deliberately vulnerable fixtures with a clean enforcement twin each
(``umdr59_seed_target``) — local and isolated; never a live target, never a
change to an existing lab. The frozen known-surface corpus for the
discovery-recall measurement (``known_surface_corpus.json``) and the seed
manifest (``seed_manifest.json``) are written next to this file by
``scripts/umdr59_freeze_artifacts.py`` before any measurement.
"""
