# UM-DR-58 — Release Evidence Reconciliation (WP-h)

The window's D0 work package (1): release/document reconciliation. Every
claim below was MEASURED on 2026-12-05 (the GitHub API for the tag and
the release; the tracked files read from the current tree; the
version-SSOT gate cited from the push ritual's own PASS lines).

## The v0.55.0 evidence chain (the current published release)

| Source | Measured value | Agrees |
| --- | --- | --- |
| `CHANGELOG.md` latest heading | `[0.55.0] — UM-DR-57 (2026-12-04)` | ✓ |
| `pyproject.toml` / `src/webpent/__init__.py` / `Dockerfile ARG WEBPENT_VERSION` / `BUILD_INFO.json package_version` | 0.55.0 (the ritual's version-ssot gate: "all sources agree: 0.55.0" — PASS on every push of this window) | ✓ |
| `PUBLICATION.json` (the app root) | `release_tag v0.55.0`, `tag_commit = published_from_head = main_head = 9ac2faf2eafd…`, `ci_run_id 47299553462`, `release_id 468915166` | ✓ |
| GitHub tag `v0.55.0` (API) | commit `9ac2faf2eafd43ae3e1f7ace0c5a4e82e5443266` | ✓ |
| GitHub Release (API, latest) | id `468915166`, tag `v0.55.0`, target `9ac2faf` | ✓ |
| `BUILD_INFO.provenance.publication` | `published: true`, `release_tag v0.55.0`, `release_url → …tag/v0.55.0`, `ci_run_id 47299553462` | ✓ |

The R2 lesson (the 53 review's finding: `release_url` pointed at
v0.49.0 inside the v0.50.0 record) is verified FIXED in the current
record — the field names the same tag as `release_tag`. The whole chain
is one head (`9ac2faf`), one tag, one release, one CI run: no orphan
field, no mismatched URL.

## The README reconciliation

The README (the unified-merge tree's document, capability table dated
2026-11-02) carried no version STRING to drift — its reconciliation is
CONTENT: the capability table now carries the measured capabilities
the window added (the report proof gate with the readiness ladder; the
operator authorization manifest at the scope chokepoint; the explicit
identity-session resume; the resource guardrails and the strict-mypy
baseline), and the Resumability row now states the explicit
`session_unavailable` contract instead of implying silent continuation.
The `../README.md` (the git root's short README) makes no version or
capability claim beyond the merge pointer — nothing to reconcile
there (measured: zero version-token occurrences in both files before
this edit).

## The 58 window's own release state (named, not yet published)

This window's work (WP-a … WP-h, commits `4589119` … this commit) is
ON MAIN-BRANCH COMMITS but NOT YET RELEASED — the release instrument is
the v0.56.0 SSOT re-bind (pyproject, `__init__.py`, Dockerfile ARG,
BUILD_INFO, CHANGELOG) + tag + Release + PUBLICATION.json + the record
commit, exactly the 0.55.0 shape, with CI green on the exact published
head read from the API. Nothing in this document pre-claims it: the
window's own acceptance gate requires the full chain measured BEFORE
the close.
