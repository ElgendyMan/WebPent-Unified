#!/usr/bin/env python3
"""UM-DR-54 E3 — the unified fail-closed push ritual.

Window law (deliverables/umdr54/DRIFT_REGISTER.md E3): ONE command runs
before every push to main, so CI is never the first place the law is
learned. Fail-closed: any check failure stops the ritual BEFORE any
push is attempted; with ``--push`` the push happens only after every
check passed (the ritual IS the push command then).

Checks, in order (fast first):

1. clean-tree      — everything committed (git status --porcelain empty).
2. push-range      — base..HEAD is non-empty (nothing to push = the
                     ritual is being invoked for nothing: fail loud).
3. frozen-files    — every entry of frozen_modules.sha256 matches its
                     file byte-for-byte, and the authority manifest
                     (docs/integration/WEBPENT_AUTHORITY_MANIFEST.json)
                     verifies via scripts/verify_frozen_manifest.py.
                     A thawed frozen file fails HERE, not in CI.
4. L7 gates        — exactly as CI runs them, verbatim:
                     ruff ratchet (scripts/check_ruff_ratchet.py),
                     dead-code ratchet (scripts/umdr42_audit_scanner.py),
                     G-08 direct-I/O inventory drift
                     (pytest -q tests/test_g02_direct_io_inventory.py).
5. version-ssot    — pyproject.toml == src/webpent/__init__.py ==
                     Dockerfile ARG WEBPENT_VERSION ==
                     BUILD_INFO.json package_version == CHANGELOG.md's
                     latest heading. One version, everywhere, including
                     the Dockerfile ARG (the named lesson).
6. buildinfo-topic — every commit in the push range that touches
                     BUILD_INFO.json must declare itself, by the same
                     law check_build_info_honesty enforces on history:
                     "BUILD_INFO re-baseline", or "BUILD_INFO re-freeze"
                     (touching ONLY BUILD_INFO.json and only the honest
                     drift fields), or the declared publication
                     conventions ("Update project to v…", "Publish v…",
                     "docs(umdrNN): the vX.Y.Z publication record …").
                     Silent drift fails HERE, not in CI.
7. self-check      — the gate never exempts itself: the ritual runs its
                     OWN contract tests (tests/test_umdr54_push_ritual.py)
                     every time, so a change to push_ritual.py passes
                     through the same ritual it administers.

Usage (from WebPent_UNIFIED/, under the project environment):

    python scripts/push_ritual.py                    # check only
    python scripts/push_ritual.py --push             # check, then push

Exit codes: 0 = every check passed (and, with --push, the push
succeeded); 1 = at least one check failed (nothing was pushed).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = PROJECT_ROOT.parent

FROZEN_MANIFEST = PROJECT_ROOT / "frozen_modules.sha256"
AUTHORITY_MANIFEST = Path("docs/integration/WEBPENT_AUTHORITY_MANIFEST.json")
SELF_TESTS = "tests/test_umdr54_push_ritual.py"

#: The BUILD_INFO pathspec as git sees it (repo-root relative) and the
#: law's qualifying subjects — mirroring check_build_info_honesty's
#: provenance-stability gate verbatim.
BI_REPO_PATH = "WebPent_UNIFIED/BUILD_INFO.json"
BI_DRIFT_KEYS = {"build_date", "suite_count", "suite_evidence"}

_RE_REBASELINE = re.compile(r"^BUILD_INFO re-baseline")
_RE_REFREEZE = re.compile(r"^BUILD_INFO re-freeze")
_RE_PUBLISH_UPDATE = re.compile(r"^Update project to v\d")
_RE_PUBLISH_VERB = re.compile(r"^Publish v\d")
_RE_PUB_RECORD = re.compile(
    r"^docs\(umdr\d+\): the v\d+\.\d+\.\d+ publication record"
)


@dataclass
class CheckResult:
    """One check's outcome, with its measured detail."""

    name: str
    ok: bool
    detail: list[str] = field(default_factory=list)
    measured: dict[str, object] = field(default_factory=dict)

    def lines(self) -> list[str]:
        status = "PASS" if self.ok else "FAIL"
        out = [f"[{status}] {self.name}"]
        out.extend(f"    {line}" for line in self.detail)
        return out


def _git(args: list[str], *, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["git", *args], cwd=PROJECT_ROOT, capture_output=True, text=True,
        check=check,
    )


def _run(cmd: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(
        cmd, cwd=PROJECT_ROOT, capture_output=True, text=True, check=False
    )


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


# ---------------------------------------------------------------------------
# 1. clean tree
# ---------------------------------------------------------------------------

def check_clean_tree() -> CheckResult:
    status = _git(["status", "--porcelain"]).stdout.strip()
    result = CheckResult("clean-tree", not status)
    if status:
        result.detail.extend(status.splitlines()[:20])
        result.measured["dirty_entries"] = len(status.splitlines())
    else:
        result.detail.append("working tree clean")
    return result


# ---------------------------------------------------------------------------
# 2. push range
# ---------------------------------------------------------------------------

def check_push_range(base: str) -> CheckResult:
    result = CheckResult("push-range", False)
    merge_base = _git(
        ["merge-base", base, "HEAD"], check=False
    ).stdout.strip()
    if not merge_base:
        result.detail.append(f"no merge-base with {base} — bad base ref?")
        return result
    count = _git(["rev-list", "--count", f"{base}..HEAD"]).stdout.strip()
    subjects = _git(
        ["log", "--format=%h %s", f"{base}..HEAD"]
    ).stdout.strip().splitlines()
    result.measured["commits_to_push"] = int(count or 0)
    result.ok = bool(subjects)
    if result.ok:
        result.detail.append(f"{count} commit(s) to push onto {base}")
        result.detail.extend(subjects[:25])
    else:
        result.detail.append(f"nothing to push onto {base}")
    return result


# ---------------------------------------------------------------------------
# 3. frozen files vs the manifests
# ---------------------------------------------------------------------------

def check_frozen_files() -> CheckResult:
    result = CheckResult("frozen-files", False)
    if not FROZEN_MANIFEST.is_file():
        result.detail.append(f"manifest missing: {FROZEN_MANIFEST}")
        return result
    entries: dict[str, str] = {}
    duplicates: list[str] = []
    for line in FROZEN_MANIFEST.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        parts = line.split(maxsplit=1)
        if len(parts) != 2:
            result.detail.append(f"malformed manifest line: {line[:80]}")
            continue
        digest, relpath = parts[0], parts[1].strip()
        if relpath in entries:
            duplicates.append(relpath)
        entries[relpath] = digest
    result.measured["manifest_entries"] = len(entries)
    if duplicates:
        result.detail.extend(f"duplicate entry: {p}" for p in duplicates[:10])
        return result
    drifted: list[str] = []
    missing: list[str] = []
    for relpath, digest in sorted(entries.items()):
        absolute = PROJECT_ROOT / relpath
        if not absolute.is_file():
            missing.append(relpath)
            continue
        if _sha256(absolute) != digest:
            drifted.append(relpath)
    result.measured["drifted"] = len(drifted)
    result.measured["missing"] = len(missing)
    if drifted or missing:
        result.detail.extend(f"THAWED (undeclared or unre-frozen): {p}"
                             for p in drifted[:15])
        result.detail.extend(f"MISSING: {p}" for p in missing[:15])
        result.detail.append(
            "protocol 53: a frozen file is touched only via a declared "
            "thaw with documented review + the window's re-freeze"
        )
        return result
    # the authority manifest (docs/integration/WEBPENT_AUTHORITY_MANIFEST.json)
    verify = _run(
        [sys.executable, "scripts/verify_frozen_manifest.py",
         "--project-root", str(PROJECT_ROOT)]
    )
    if verify.returncode != 0:
        result.detail.append("authority manifest verification FAILED:")
        result.detail.extend(verify.stdout.strip().splitlines()[:10])
        result.detail.extend(verify.stderr.strip().splitlines()[:5])
        return result
    result.ok = True
    result.detail.append(
        f"{len(entries)} frozen entries verified byte-for-byte"
    )
    result.detail.append(
        "authority manifest: OK (" + verify.stdout.strip().splitlines()[-1][:80]
        + ")" if verify.stdout.strip() else "authority manifest: OK"
    )
    return result


# ---------------------------------------------------------------------------
# 4. the three L7 gates, exactly as CI runs them
# ---------------------------------------------------------------------------

def check_l7_gates() -> CheckResult:
    result = CheckResult("l7-gates", False)
    gates = [
        ("ruff-ratchet", [sys.executable, "scripts/check_ruff_ratchet.py"]),
        ("dead-code-ratchet", [sys.executable, "scripts/umdr42_audit_scanner.py"]),
        ("g08-inventory-drift",
         [sys.executable, "-m", "pytest", "-q", "tests/test_g02_direct_io_inventory.py"]),
    ]
    failed = False
    for name, cmd in gates:
        proc = _run(cmd)
        ok = proc.returncode == 0
        result.measured[f"{name}_exit"] = proc.returncode
        if not ok:
            failed = True
            tail = (proc.stdout + proc.stderr).strip().splitlines()
            result.detail.append(f"{name} FAILED (exit {proc.returncode}):")
            result.detail.extend(tail[-12:])
        else:
            result.detail.append(f"{name}: green")
    result.ok = not failed
    return result


# UM-DR-55 (L10's promise from window 54): the two broad-exception gates
# that broke red on the branch while the targeted wings stayed green are
# now a fail-closed check of their own before every push to main.
EXCEPTION_GATE_TESTS = (
    "tests/test_editable_broad_exceptions_gate.py",
    "tests/test_p1_exception_hygiene.py",
)


def check_exception_gates() -> CheckResult:
    result = CheckResult("exception-gates", False)
    proc = _run([sys.executable, "-m", "pytest", "-q", *EXCEPTION_GATE_TESTS])
    result.measured["exit"] = proc.returncode
    result.ok = proc.returncode == 0
    if not result.ok:
        tail = (proc.stdout + proc.stderr).strip().splitlines()
        result.detail.append(f"exception gates FAILED (exit {proc.returncode}):")
        result.detail.extend(tail[-12:])
    else:
        result.detail.append("exception gates: green")
    return result


# ---------------------------------------------------------------------------
# 5. version SSOT (including the Dockerfile ARG)
# ---------------------------------------------------------------------------

def check_version_ssot() -> CheckResult:
    result = CheckResult("version-ssot", False)
    versions: dict[str, str | None] = {}

    def _read(rel: str) -> str | None:
        try:
            return (PROJECT_ROOT / rel).read_text(encoding="utf-8")
        except OSError:
            return None

    pyproject = _read("pyproject.toml")
    match = (re.search(r'^version\s*=\s*"([^"]+)"', pyproject, re.MULTILINE)
             if pyproject else None)
    versions["pyproject.toml"] = match.group(1) if match else None

    init = _read("src/webpent/__init__.py")
    match = (re.search(r'^__version__\s*=\s*"([^"]+)"', init, re.MULTILINE)
             if init else None)
    versions["src/webpent/__init__.py"] = match.group(1) if match else None

    dockerfile = _read("Dockerfile")
    match = (re.search(r"^ARG WEBPENT_VERSION=([^\s]+)", dockerfile,
                       re.MULTILINE) if dockerfile else None)
    versions["Dockerfile ARG"] = match.group(1) if match else None

    try:
        build_info = json.loads(
            (PROJECT_ROOT / "BUILD_INFO.json").read_text(encoding="utf-8"))
        versions["BUILD_INFO.json"] = build_info.get("package_version")
    except (OSError, json.JSONDecodeError):
        versions["BUILD_INFO.json"] = None

    changelog = _read("CHANGELOG.md")
    headings = (re.findall(r"^## \[(\d+\.\d+\.\d+)\]", changelog,
                           re.MULTILINE) if changelog else [])
    versions["CHANGELOG.md (latest)"] = headings[0] if headings else None

    result.measured["versions"] = versions
    if any(value is None for value in versions.values()):
        result.detail.extend(
            f"{name}: {'MISSING' if value is None else value}"
            for name, value in versions.items()
        )
        return result
    unique = set(versions.values())
    if len(unique) != 1:
        result.detail.extend(f"{name}: {value}"
                             for name, value in versions.items())
        result.detail.append("one version must live everywhere — "
                             "the named lesson (Dockerfile ARG included)")
        return result
    result.ok = True
    result.detail.append(f"all sources agree: {next(iter(unique))}")
    return result


# ---------------------------------------------------------------------------
# 6. BUILD_INFO commit-topic lint over the push range
# ---------------------------------------------------------------------------

def _changed_bi_keys(sha: str) -> set[str]:
    diff = _git(["show", sha, "--", "BUILD_INFO.json"]).stdout
    return {
        match.group(1)
        for match in re.finditer(
            r'^[+-]\s*"([a-z_0-9]+)":', diff, re.MULTILINE)
    }


def _bi_value_diff_keys(sha: str) -> set[str]:
    """UM-DR-65 (2026-12-17): the SEMANTIC BUILD_INFO diff keys of a
    commit — parse the parent's and the commit's BUILD_INFO and report
    only keys whose VALUES differ (dotted paths). The fdf5bb0 repair
    gave check_build_info_honesty this exact helper because the textual
    scan counted every key of a json.dump-reformatted file as changed;
    the ritual's topic gate now measures the same truth (a formatting
    rewrite changes no VALUES, so it reports no keys)."""
    import json as _json  # noqa: PLC0415 — local, like the honesty gate's

    def _load(ref: str) -> dict | None:
        try:
            return _json.loads(
                _git(["show", f"{ref}:{BI_REPO_PATH}"]).stdout)
        except Exception:  # noqa: BLE001 — any load failure falls back
            return None

    def _walk(old, new, prefix: str = "") -> set[str]:
        keys: set[str] = set()
        if isinstance(old, dict) and isinstance(new, dict):
            for key in old.keys() | new.keys():
                name = f"{prefix}{key}"
                if key not in old or key not in new:
                    keys.add(name)
                else:
                    keys |= _walk(old[key], new[key], f"{name}.")
        elif old != new:
            keys.add(prefix.rstrip("."))
        return keys

    parents = _git(["rev-parse", f"{sha}^@"]).stdout.split()
    old = _load(parents[0]) if parents else {}
    new = _load(sha)
    if new is None:
        return _changed_bi_keys(sha)
    return _walk(old or {}, new)


#: UM-DR-65: the WP engineering-commit class the honesty gate admits
#: (its gate 6, the UM-DR-62/63 broadening) — re-bind-only keys
_RE_WP_CLASS = re.compile(r"^(fix|feat)\(umdr\d+\): (WP-\d|declare |the )")
_WP_REBIND_KEYS = {"manifest_digest", "manifest_digest_note"}


def _qualifying_bi_touch(subject: str, sha: str) -> list[str]:
    """The topic law, mirroring check_build_info_honesty gate 6."""
    files = [
        line for line in
        _git(["show", "--name-only", "--format=", sha]).stdout.splitlines()
        if line.strip()
    ]
    only_bi = files == [BI_REPO_PATH]
    problems: list[str] = []
    if _RE_REBASELINE.match(subject):
        # later re-baselines must touch ONLY BUILD_INFO.json
        if not only_bi:
            problems.append("re-baseline after the first must touch ONLY "
                            "BUILD_INFO.json")
    elif _RE_REFREEZE.match(subject):
        if not only_bi:
            problems.append("re-freeze must touch ONLY BUILD_INFO.json")
        else:
            changed = _changed_bi_keys(sha)
            non_drift = changed - BI_DRIFT_KEYS
            if non_drift:
                problems.append(
                    f"re-freeze modified non-drift fields: {sorted(non_drift)}")
    elif (_RE_PUBLISH_UPDATE.match(subject) or _RE_PUBLISH_VERB.match(subject)
          or _RE_PUB_RECORD.match(subject)):
        pass  # the declared publication conventions
    elif _RE_WP_CLASS.match(subject):
        # UM-DR-65 (2026-12-17): the WP engineering-commit class, the
        # SAME rule the honesty gate's fdf5bb0 repair admitted — a
        # window's engineering commit (WP-N or a named follow-up) may
        # carry the same-commit re-pin's manifest re-bind and NOTHING
        # else in BUILD_INFO, measured SEMANTICALLY (dotted-path leaves
        # map onto the allowed set). Any other BUILD_INFO change inside
        # an engineering commit is silent drift and still fails.
        changed = _bi_value_diff_keys(sha)
        changed_leaves = {key.rsplit(".", 1)[-1] for key in changed}
        if not changed_leaves <= _WP_REBIND_KEYS:
            extra = sorted(changed_leaves - _WP_REBIND_KEYS)
            problems.append(
                f"WP engineering commit modified non-rebind BUILD_INFO "
                f"fields: {extra}")
    else:
        problems.append(
            "subject does not declare a re-baseline or re-freeze")
    return problems


def check_buildinfo_topics(base: str) -> CheckResult:
    result = CheckResult("buildinfo-topic-lint", False)
    # pathspec is cwd-relative (the ritual runs from WebPent_UNIFIED/,
    # exactly like check_build_info_honesty's own git calls); the
    # name-only output of `git show` is repo-root relative and is
    # compared against BI_REPO_PATH.
    log = _git([
        "log", "--format=%H%x00%s", f"{base}..HEAD", "--", "BUILD_INFO.json",
    ]).stdout.strip().splitlines()
    result.measured["bi_touching_commits"] = len(log)
    failures: list[str] = []
    for line in log:
        sha, _, subject = line.partition("\x00")
        for problem in _qualifying_bi_touch(subject, sha):
            failures.append(f"{sha[:12]} «{subject[:70]}»: {problem}")
    if failures:
        result.detail.extend(failures[:15])
        return result
    result.ok = True
    if log:
        result.detail.append(
            f"{len(log)} BUILD_INFO-touching commit(s) all declare themselves")
    else:
        result.detail.append("no BUILD_INFO-touching commits in range")
    return result


# ---------------------------------------------------------------------------
# 7. self-check — the gate never exempts itself
# ---------------------------------------------------------------------------

def check_self(*, _self_check: bool = True) -> CheckResult:
    result = CheckResult("self-check (the ritual's own contract tests)", False)
    if not _self_check:  # test-only escape: used by the ritual's own tests
        result.ok = True
        result.detail.append("skipped by explicit test-only flag")
        return result
    proc = _run([sys.executable, "-m", "pytest", "-q", SELF_TESTS])
    result.measured["exit"] = proc.returncode
    result.ok = proc.returncode == 0
    tail = proc.stdout.strip().splitlines()
    result.detail.append(tail[-1] if tail else "(no output)")
    if not result.ok:
        result.detail.extend(tail[-12:])
    return result


# ---------------------------------------------------------------------------
# the ritual
# ---------------------------------------------------------------------------

def run_ritual(*, base: str = "origin/main", do_push: bool = False,
               _self_check: bool = True) -> int:
    checks: list[CheckResult] = []
    checks.append(check_clean_tree())
    if not checks[-1].ok:
        _report(checks)
        return 1
    checks.append(check_push_range(base))
    if not checks[-1].ok:
        _report(checks)
        return 1
    checks.append(check_frozen_files())
    checks.append(check_l7_gates())
    checks.append(check_exception_gates())
    checks.append(check_version_ssot())
    checks.append(check_buildinfo_topics(base))
    checks.append(check_self(_self_check=_self_check))
    _report(checks)
    if not all(check.ok for check in checks):
        print("\nRITUAL: FAIL — nothing pushed.")
        return 1
    if not do_push:
        print("\nRITUAL: PASS (check-only; rerun with --push to push).")
        return 0
    push = subprocess.run(
        ["git", "push", "origin", "HEAD:main"],
        cwd=PROJECT_ROOT, check=False,
    )
    if push.returncode != 0:
        print("\nRITUAL: checks passed but the PUSH failed — investigate.")
        return 1
    print("\nRITUAL: PASS — pushed.")
    return 0


def _report(checks: list[CheckResult]) -> None:
    for check in checks:
        for line in check.lines():
            print(line)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="UM-DR-54: the unified fail-closed push ritual")
    parser.add_argument("--base", default="origin/main",
                        help="the ref being pushed onto (default origin/main)")
    parser.add_argument("--push", action="store_true",
                        help="after every check passes, push HEAD to main")
    args = parser.parse_args()
    return run_ritual(base=args.base, do_push=args.push)


if __name__ == "__main__":
    raise SystemExit(main())
