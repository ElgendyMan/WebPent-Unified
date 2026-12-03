"""UM-DR-53 A2 — regression guards for the publication-block coherence.

The v0.50.0 BUILD_INFO carried four bookkeeping defects no gate saw: a
release_url pointing at the previous tag beside tag/id v0.50.0, a
git_head bound to the UM-DR-45 tip, an evidence block describing an
older battery than the durable record beside it, and an unexplained
accounting_consistent=0. Each gets a failing case against
check_build_info_honesty.evaluate, and the real record must pass.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))
sys.path.insert(0, str(REPO))
import check_build_info_honesty as gate  # noqa: E402

from tests.test_umdr36_1_build_info_provenance import (  # noqa: E402
    RESOLVABLE_OLD,
    UNRESOLVABLE,
    _valid_info,
)

TAG_COMMIT = "b" * 40
CI_RUN = 46116246889
RELEASE_ID = 461400266


OTHER_HEAD = "c" * 40


class _Completed:
    def __init__(self, args, stdout, returncode):
        self.args, self.stdout, self.returncode = args, stdout, returncode


class _FakeGit:
    """git answers for a published v0.50.0 on TAG_COMMIT (an ancestor of
    HEAD); OTHER_HEAD is a resolvable commit outside the lineage."""

    def __init__(self, *, tag_commit: str = TAG_COMMIT,
                 lineage: set[str] | None = None):
        self.tag_commit = tag_commit
        self.lineage = lineage or {TAG_COMMIT, RESOLVABLE_OLD}
        self.resolvable = self.lineage | {OTHER_HEAD, gate.RECOVERY_BASELINE}

    def __call__(self, args, root=None):
        cmd = list(args)
        out, code = "", 0
        if cmd[0] == "remote":
            out = "https://github.com/ElgendyMan/WebPent-Unified.git"
        elif cmd[0] == "rev-parse":
            code = 0 if self.tag_commit else 1
            out = self.tag_commit
        elif cmd[0] == "merge-base":
            # merge-base --is-ancestor <sha> <ref>
            sha, ref = cmd[2], cmd[3]
            code = 0 if (sha in self.lineage
                         and (ref == "HEAD" or ref in self.lineage)) else 1
        elif cmd[0] == "cat-file" and cmd[1] == "-t":
            sha = cmd[2]
            code = 0 if sha in self.resolvable else 1
            out = "commit" if code == 0 else ""
        elif cmd[0] == "cat-file":  # cat-file -e <sha>^{commit}
            code = 0 if cmd[2].replace("^{commit}", "") in self.resolvable \
                else 1
        elif cmd[0] == "log":  # provenance stability: untouched
            out = ""
        return _Completed(cmd, out, code)


def _published_info() -> dict:
    info = _valid_info()
    info["git_head"] = TAG_COMMIT
    info["provenance"]["publication"] = {
        "published": True, "release_tag": "v0.54.0",
        "release_url": "https://github.com/ElgendyMan/WebPent-Unified/"
                       "releases/tag/v0.54.0",
        "release_id": RELEASE_ID, "ci_run_id": CI_RUN,
        "package_version": "0.54.0", "published_head": TAG_COMMIT,
    }
    return info


def _record(tmp_path, **overrides) -> Path:
    record = {"package_version": "0.54.0", "release_tag": "v0.54.0",
              "release_url": "https://github.com/ElgendyMan/WebPent-Unified/"
                             "releases/tag/v0.54.0",
              "release_id": RELEASE_ID, "ci_run_id": CI_RUN,
              "main_head": TAG_COMMIT}
    record.update(overrides)
    path = tmp_path / "PUBLICATION.json"
    path.write_text(json.dumps(record))
    return path


def _durable() -> dict:
    return {"source_commit": RESOLVABLE_OLD,
            "lockfile_sha256": "f" * 64,
            "coverage": {"percent_covered": 77.69},
            "tree_clean": True,
            "accounting_v3": {"invariants_all_true": True,
                              "collection_skips": 1, "started_items": 9096},
            "accounting_cross_check": {"all_agree": True},
            "accounting": None}


@pytest.fixture
def published(tmp_path, monkeypatch):
    monkeypatch.setattr(gate, "_git", _FakeGit())
    monkeypatch.setattr(gate, "PUBLICATION_RECORD",
                        _record(tmp_path))
    return _published_info()


def _run(info, durable=None):
    durable = durable or _durable()
    if durable.get("accounting") is None:
        durable["accounting"] = info["provenance"]["test_accounting"]
    failures, _ = gate.evaluate(info, collected_probe="skip",
                                evidence_record=durable)
    return failures


def test_a_coherent_published_record_passes(published):
    assert _run(published) == []


def test_release_url_must_agree_with_the_tag(published):
    published["provenance"]["publication"]["release_url"] = (
        "https://github.com/ElgendyMan/WebPent-Unified/releases/tag/v0.49.0")
    failures = _run(published)
    assert any("release_url" in f and "does not agree" in f for f in failures)


def test_published_head_must_be_the_tag_commit(published):
    published["provenance"]["publication"]["published_head"] = RESOLVABLE_OLD
    failures = _run(published)
    assert any("published_head" in f for f in failures)


def test_publication_record_must_agree_field_by_field(published, tmp_path,
                                                      monkeypatch):
    monkeypatch.setattr(gate, "PUBLICATION_RECORD",
                        _record(tmp_path, release_id=1, ci_run_id=2))
    failures = _run(published)
    assert any("PUBLICATION.json.release_id" in f for f in failures)
    assert any("PUBLICATION.json.ci_run_id" in f for f in failures)


def test_a_missing_publication_record_fails(published, tmp_path, monkeypatch):
    monkeypatch.setattr(gate, "PUBLICATION_RECORD",
                        tmp_path / "absent.json")
    assert any("absent.json is missing" in f for f in _run(published))


def test_a_tag_outside_the_lineage_fails(published, monkeypatch):
    monkeypatch.setattr(gate, "_git", _FakeGit(lineage={RESOLVABLE_OLD}))
    assert any("not an ancestor of HEAD" in f for f in _run(published))


def test_git_head_must_not_predate_the_source_revision(published, monkeypatch):
    published["git_head"] = OTHER_HEAD
    # OTHER_HEAD resolves as a commit but is outside the lineage: the
    # source revision is not its ancestor
    monkeypatch.setattr(gate, "_git", _FakeGit(lineage={RESOLVABLE_OLD}))
    failures = _run(published)
    assert any("predates provenance.source_revision" in f for f in failures)
    assert any("not an ancestor of HEAD" in f for f in failures)


def test_every_documented_sha_must_resolve(published):
    published["units_closed"].append("UM-DR-99 at " + UNRESOLVABLE)
    assert any("not a resolvable object" in f for f in _run(published))


def test_evidence_block_must_equal_the_durable_record(published):
    published["provenance"]["evidence"] = {
        "coverage_percent": 77.1, "lockfile_sha256": "0" * 64,
        "durable_release_record": "deliverables/nowhere/FULL_SUITE_EVIDENCE.json",
        "tree_clean_at_test_start": False,
    }
    failures = _run(published)
    assert any("coverage_percent" in f for f in failures)
    assert any("lockfile_sha256" in f for f in failures)
    assert any("does not exist in the tree" in f for f in failures)
    assert any("tree_clean_at_test_start must be true" in f for f in failures)


def test_an_unexplained_accounting_inconsistency_fails(published):
    accounting = published["provenance"]["test_accounting"]
    accounting["accounting_consistent"] = 0
    durable = _durable()
    durable["accounting"] = dict(accounting)
    assert any("accounting_semantics" in f for f in _run(published, durable))
    published["provenance"]["accounting_semantics"] = {"why": "explained"}
    assert not any("accounting_semantics" in f
                   for f in _run(published, durable))


def test_the_real_record_passes_the_coherence_gate():
    info = json.loads(gate.BI.read_text(encoding="utf-8"))
    durable = json.loads(gate.EVIDENCE.read_text(encoding="utf-8"))
    failures, notes = gate.evaluate(info, collected_probe="skip",
                                    evidence_record=durable)
    assert failures == [], failures
    assert any("provenance stability" in n for n in notes)
