#!/usr/bin/env python3
"""UM-DR-54 E3 — contract tests for the unified push ritual.

The law (deliverables/umdr54/DRIFT_REGISTER.md E3): one fail-closed
command before every push — frozen files vs manifest, the three L7
gates exactly as CI runs them, version SSOT including the Dockerfile
ARG, BUILD_INFO commit-topic lint, and the self-check (the gate never
exempts itself). These tests pin each clause on fixture repositories;
the ritual's own tests are part of the ritual itself.
"""
from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

import scripts.push_ritual as ritual
from scripts.push_ritual import CheckResult


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True, text=True, check=True,
    ).stdout


def _commit(repo: Path, message: str, files: dict[str, str]) -> None:
    for rel, content in files.items():
        target = repo / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    _git(repo, "add", "-A")
    _git(
        repo, "-c", "user.name=umdr54-test", "-c",
        "user.email=test@test.invalid", "commit", "-m", message,
    )


@pytest.fixture()
def repo(tmp_path: Path) -> Path:
    """A tiny git repository with one commit (the base)."""
    repo = tmp_path / "repo"
    (repo / "WebPent_UNIFIED").mkdir(parents=True)
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    _git(repo, "checkout", "-q", "-b", "main")
    _commit(repo, "base", {"WebPent_UNIFIED/README.md": "base\n"})
    _git(repo, "branch", "origin-base")
    return repo


def _point_ritual_at(repo: Path, monkeypatch) -> None:
    project = repo / "WebPent_UNIFIED"
    monkeypatch.setattr(ritual, "PROJECT_ROOT", project)
    monkeypatch.setattr(ritual, "REPO_ROOT", repo)
    monkeypatch.setattr(
        ritual, "FROZEN_MANIFEST", project / "frozen_modules.sha256"
    )


# ---------------------------------------------------------------------------
# clean tree
# ---------------------------------------------------------------------------

def test_clean_tree_passes_when_committed(repo, monkeypatch) -> None:
    _point_ritual_at(repo, monkeypatch)
    result = ritual.check_clean_tree()
    assert result.ok


def test_clean_tree_fails_when_dirty(repo, monkeypatch) -> None:
    _point_ritual_at(repo, monkeypatch)
    (repo / "WebPent_UNIFIED" / "README.md").write_text("dirty\n")
    result = ritual.check_clean_tree()
    assert not result.ok
    assert result.measured["dirty_entries"] >= 1


# ---------------------------------------------------------------------------
# push range
# ---------------------------------------------------------------------------

def test_push_range_requires_commits(repo, monkeypatch) -> None:
    _point_ritual_at(repo, monkeypatch)
    _commit(repo, "second", {"WebPent_UNIFIED/next.txt": "x\n"})
    result = ritual.check_push_range("origin-base")
    assert result.ok
    assert result.measured["commits_to_push"] == 1


def test_push_range_fails_when_empty(repo, monkeypatch) -> None:
    _point_ritual_at(repo, monkeypatch)
    result = ritual.check_push_range("origin-base")
    assert not result.ok


# ---------------------------------------------------------------------------
# frozen files vs the manifest
# ---------------------------------------------------------------------------

def _write_manifest(repo: Path, files: dict[str, str]) -> None:
    import hashlib

    lines = []
    for rel, content in files.items():
        target = repo / "WebPent_UNIFIED" / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        digest = hashlib.sha256(target.read_bytes()).hexdigest()
        lines.append(f"{digest}  {rel}")
    (repo / "WebPent_UNIFIED" / "frozen_modules.sha256").write_text(
        "\n".join(lines) + "\n", encoding="utf-8"
    )
    # the authority manifest verification is stubbed for fixtures
    (repo / "WebPent_UNIFIED" / "scripts").mkdir(exist_ok=True)
    (repo / "WebPent_UNIFIED" / "verify_stubbed.marker").write_text("")


def test_frozen_files_pass_when_bytes_match(repo, monkeypatch) -> None:
    _point_ritual_at(repo, monkeypatch)
    _write_manifest(repo, {"src/a.py": "print('a')\n"})
    monkeypatch.setattr(
        ritual, "_run",
        lambda cmd: subprocess.CompletedProcess(
            cmd, 0, "FROZEN MANIFEST: OK (1 files)", "")
    )
    result = ritual.check_frozen_files()
    assert result.ok
    assert result.measured["manifest_entries"] == 1
    assert result.measured["drifted"] == 0


def test_frozen_files_fail_on_thawed_drift(repo, monkeypatch) -> None:
    _point_ritual_at(repo, monkeypatch)
    _write_manifest(repo, {"src/a.py": "print('a')\n"})
    # a frozen file was edited without a declared re-freeze
    (repo / "WebPent_UNIFIED" / "src" / "a.py").write_text("print('drift')\n")
    result = ritual.check_frozen_files()
    assert not result.ok
    assert result.measured["drifted"] == 1
    assert any("THAWED" in line for line in result.detail)


def test_frozen_files_fail_on_missing_file(repo, monkeypatch) -> None:
    _point_ritual_at(repo, monkeypatch)
    _write_manifest(repo, {"src/a.py": "print('a')\n"})
    (repo / "WebPent_UNIFIED" / "src" / "a.py").unlink()
    result = ritual.check_frozen_files()
    assert not result.ok
    assert result.measured["missing"] == 1


# ---------------------------------------------------------------------------
# version SSOT (including the Dockerfile ARG)
# ---------------------------------------------------------------------------

def _write_versions(repo: Path, version: str, *, dockerfile: str | None = None,
                    changelog: str | None = None) -> None:
    project = repo / "WebPent_UNIFIED"
    (project / "pyproject.toml").write_text(
        f'[project]\nversion = "{version}"\n', encoding="utf-8")
    (project / "src" / "webpent").mkdir(parents=True, exist_ok=True)
    (project / "src" / "webpent" / "__init__.py").write_text(
        f'__version__ = "{version}"\n', encoding="utf-8")
    (project / "Dockerfile").write_text(
        f"FROM python:3.12\nARG WEBPENT_VERSION={dockerfile or version}\n",
        encoding="utf-8")
    (project / "BUILD_INFO.json").write_text(
        json.dumps({"package_version": version}), encoding="utf-8")
    (project / "CHANGELOG.md").write_text(
        changelog or f"## [{version}] — window (2026-01-01)\n",
        encoding="utf-8")


def test_version_ssot_passes_when_all_agree(repo, monkeypatch) -> None:
    _point_ritual_at(repo, monkeypatch)
    _write_versions(repo, "0.52.0")
    result = ritual.check_version_ssot()
    assert result.ok


def test_version_ssot_fails_on_dockerfile_arg_drift(repo, monkeypatch) -> None:
    """The named lesson: the Dockerfile ARG is part of the SSOT."""
    _point_ritual_at(repo, monkeypatch)
    _write_versions(repo, "0.52.0", dockerfile="0.51.0")
    result = ritual.check_version_ssot()
    assert not result.ok
    assert any("Dockerfile" in line for line in result.detail)


def test_version_ssot_fails_on_changelog_drift(repo, monkeypatch) -> None:
    _point_ritual_at(repo, monkeypatch)
    _write_versions(repo, "0.52.0",
                    changelog="## [0.51.0] — older\n## [0.52.0] — newer\n")
    result = ritual.check_version_ssot()
    assert not result.ok


# ---------------------------------------------------------------------------
# BUILD_INFO commit-topic lint (the gate-6 law over the push range)
# ---------------------------------------------------------------------------

_BI = "WebPent_UNIFIED/BUILD_INFO.json"


def _range_touching(repo: Path, subject: str, files: dict[str, str]) -> None:
    _commit(repo, subject, files)


def test_refreeze_topic_touching_only_buildinfo_passes(
    repo, monkeypatch
) -> None:
    _point_ritual_at(repo, monkeypatch)
    _range_touching(repo, "BUILD_INFO re-freeze: the window close", {
        _BI: json.dumps({"build_date": "2026-11-29", "suite_count": 1,
                         "suite_evidence": "x"}) + "\n"})
    result = ritual.check_buildinfo_topics("origin-base")
    assert result.ok
    assert result.measured["bi_touching_commits"] == 1


def test_refreeze_topic_touching_two_files_fails(repo, monkeypatch) -> None:
    _point_ritual_at(repo, monkeypatch)
    _range_touching(repo, "BUILD_INFO re-freeze: oops", {
        _BI: json.dumps({"suite_count": 1}) + "\n",
        "WebPent_UNIFIED/other.txt": "x\n"})
    result = ritual.check_buildinfo_topics("origin-base")
    assert not result.ok
    assert any("ONLY BUILD_INFO.json" in line for line in result.detail)


def test_refreeze_modifying_non_drift_keys_fails(repo, monkeypatch) -> None:
    _point_ritual_at(repo, monkeypatch)
    # pretty-printed like the real record — one key per line, the shape
    # the topic law's changed-key diff reads
    _range_touching(repo, "BUILD_INFO re-freeze: sneaky", {
        _BI: json.dumps({"package_version": "9.9.9"}, indent=1) + "\n"})
    result = ritual.check_buildinfo_topics("origin-base")
    assert not result.ok
    assert any("non-drift" in line for line in result.detail)


def test_publication_snapshot_topic_passes(repo, monkeypatch) -> None:
    _point_ritual_at(repo, monkeypatch)
    _range_touching(repo, "Update project to v0.52.0 — the window release", {
        _BI: json.dumps({"package_version": "0.52.0"}) + "\n",
        "WebPent_UNIFIED/pyproject.toml": 'version = "0.52.0"\n'})
    result = ritual.check_buildinfo_topics("origin-base")
    assert result.ok


def test_publication_record_topic_passes(repo, monkeypatch) -> None:
    _point_ritual_at(repo, monkeypatch)
    _range_touching(
        repo,
        "docs(umdr54): the v0.52.0 publication record — PUBLICATION.json "
        "+ the BUILD_INFO publication block",
        {_BI: json.dumps({"package_version": "0.52.0"}) + "\n",
         "WebPent_UNIFIED/PUBLICATION.json": "{}\n"})
    result = ritual.check_buildinfo_topics("origin-base")
    assert result.ok


def test_silent_drift_topic_fails(repo, monkeypatch) -> None:
    _point_ritual_at(repo, monkeypatch)
    _range_touching(repo, "fix: tweak the build info quietly", {
        _BI: json.dumps({"suite_count": 2}) + "\n"})
    result = ritual.check_buildinfo_topics("origin-base")
    assert not result.ok
    assert any("does not declare" in line for line in result.detail)


# ---------------------------------------------------------------------------
# the L7 gates are exactly CI's three, verbatim
# ---------------------------------------------------------------------------

def test_l7_gate_commands_match_ci() -> None:
    """The ritual runs the SAME three gates CI runs — the local law and
    the CI law can never drift apart."""
    import inspect

    source = inspect.getsource(ritual.check_l7_gates)
    assert "scripts/check_ruff_ratchet.py" in source
    assert "scripts/umdr42_audit_scanner.py" in source
    assert "tests/test_g02_direct_io_inventory.py" in source


def test_l7_gates_fail_closed_on_nonzero_exit(monkeypatch) -> None:
    calls: list[list[str]] = []

    def fake_run(cmd):
        calls.append(cmd)
        return subprocess.CompletedProcess(
            cmd, 1 if "ruff" in " ".join(cmd) else 0, "", "boom")

    monkeypatch.setattr(ritual, "_run", fake_run)
    result = ritual.check_l7_gates()
    assert not result.ok
    assert result.measured["ruff-ratchet_exit"] == 1
    assert len(calls) == 3


# ---------------------------------------------------------------------------
# the self-check — the gate never exempts itself
# ---------------------------------------------------------------------------

def test_self_check_command_is_the_ritual_own_tests() -> None:
    assert ritual.SELF_TESTS == "tests/test_umdr54_push_ritual.py"
    assert (ritual.PROJECT_ROOT / ritual.SELF_TESTS).is_file(), (
        "the ritual's self-tests must exist — the gate cannot exempt itself"
    )


def test_self_check_test_only_escape(monkeypatch) -> None:
    """The _self_check=False escape exists ONLY for these tests; the
    ritual itself always runs its own suite (see run_ritual's call)."""
    result = ritual.check_self(_self_check=False)
    assert result.ok
    assert "test-only" in result.detail[0]


def test_run_ritual_always_includes_the_self_check(monkeypatch) -> None:
    """run_ritual's check list contains check_self — by construction the
    ritual cannot skip its own gate."""
    import inspect

    source = inspect.getsource(ritual.run_ritual)
    assert "check_self(" in source


# ---------------------------------------------------------------------------
# fail-closed end to end — a red check stops everything before a push
# ---------------------------------------------------------------------------

def test_run_ritual_fails_closed_before_any_push(repo, monkeypatch) -> None:
    _point_ritual_at(repo, monkeypatch)
    _commit(repo, "second", {"WebPent_UNIFIED/next.txt": "x\n"})
    # version SSOT is broken on this fixture -> the ritual must stop
    pushed: list[str] = []
    real_run = subprocess.run

    def _guard_run(cmd, *args, **kwargs):
        if isinstance(cmd, list) and cmd[:2] == ["git", "push"]:
            pushed.append("attempted")
            raise AssertionError("the ritual must not push on a red check")
        return real_run(cmd, *args, **kwargs)

    monkeypatch.setattr(ritual.subprocess, "run", _guard_run)
    rc = ritual.run_ritual(base="origin-base", do_push=True, _self_check=False)
    assert rc == 1
    assert pushed == []


def test_run_ritual_passes_when_everything_is_green(
    repo, monkeypatch
) -> None:
    _point_ritual_at(repo, monkeypatch)
    _write_manifest(repo, {"src/a.py": "print('a')\n"})
    _write_versions(repo, "0.52.0")
    # the commit that carries the version files declares itself the way
    # the publication convention does (it legitimately touches
    # BUILD_INFO.json — the topic law must accept it)
    _commit(repo, "Update project to v0.52.0 — the window release",
            {"WebPent_UNIFIED/src/a.py": "print('a')\n"})
    monkeypatch.setattr(
        ritual, "check_l7_gates",
        lambda: CheckResult("l7-gates", True, ["(stubbed green)"]),
    )
    # UM-DR-55: the seventh check (broad-exception gates) is stubbed
    # green here exactly like its siblings — the real gate files run in
    # the suite itself and inside check_self's own pytest invocation.
    monkeypatch.setattr(
        ritual, "check_exception_gates",
        lambda: CheckResult("exception-gates", True, ["(stubbed green)"]),
    )
    monkeypatch.setattr(
        ritual, "check_self",
        lambda **kw: CheckResult("self-check", True, ["(stubbed green)"]),
    )
    monkeypatch.setattr(
        ritual, "_run",
        lambda cmd: subprocess.CompletedProcess(
            cmd, 0, "FROZEN MANIFEST: OK (1 files)", "")
    )
    rc = ritual.run_ritual(base="origin-base", do_push=False)
    assert rc == 0
