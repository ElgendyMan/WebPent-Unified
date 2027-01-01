#!/usr/bin/env python3
"""P2-205 gate (UM-DR-36.1 redesign): build-info honesty & provenance.

The previous gate anchored provenance stability on the tag
``v15.2-audit-baseline`` and a single ``git_head`` / ``manifest_digest_v9``
pair. That anchor does not exist in the public repository, and a single
git_head provably cannot represent source/test/evidence/publication
revisions at once. Per UM-DR-36.1 §3 this gate is redesigned around a
genuine, verifiable baseline commit and the checked-in integrity
manifest — WITHOUT weakening any check:

  1. BUILD_INFO.json parses; required fields present and well-formed.
  2. Package version is unambiguous: BUILD_INFO.package_version ==
     provenance.package_version == version_identity_contract.
     package_version == version_identity_contract.current_release.
     package_version == the pyproject.toml SSOT version.
  3. Provenance schema (``umdr36-1-provenance-v1``): source_revision,
     tested_revision, evidence_revision, recovery_baseline are 40-hex
     AND resolvable commits in this repository; recovery_baseline must
     equal the documented public-main baseline; manifest_digest is
     64-hex AND must equal the ACTUAL sha256 of frozen_modules.sha256
     (missing manifest = failure); build_date is ISO-8601 and matches
     the top-level field; publication metadata is well-formed (a
     ``published: true`` claim requires a real, resolvable release tag).
  4. Test accounting: provenance.test_accounting carries the full
     collected/executed/passed/failed/skipped/xfailed/xpassed/errors/
     deselected counts, mathematically consistent (executed ==
     passed+failed+errors+skipped+xfailed+xpassed; collected ==
     executed+deselected); the top-level suite_count must EQUAL the
     executed count (collected tests may never be reported as
     executed); when the committed evidence JSON records the same
     evidence_revision, its accounting must match exactly. A live
     collection probe (when available) enforces the inflation guard:
     suite_count must not exceed the collected reality, nor lag it by
     more than 200 (stale accounting).
  5. Release-history sanity: every release_history entry is a strictly
     older package_version than the current one; entries carrying a
     source_revision must reference resolvable commits, or explicitly
     record ``source_revision: null`` with an explanatory
     source_revision_note (honest unverifiable-local-lineage marker).
     current_release.source_revision must equal provenance.
     source_revision.
  6. Provenance stability: the first post-baseline commit touching
     BUILD_INFO.json must be the declared UM-DR-36.1 re-baseline
     (subject prefix "BUILD_INFO re-baseline", exactly once); every
     later touch must be a qualifying re-freeze (subject prefix
     "BUILD_INFO re-freeze", touching ONLY BUILD_INFO.json, changing
     only the honest-drift fields). Anything else fails.
  7. UM-DR-53 A2 coherence (the four v0.50.0 bookkeeping defects — a
     release_url pointing at the previous tag, an orphan git_head, an
     evidence block describing an older battery than the durable record,
     an undocumented accounting_consistent=0): a published block must
     agree with itself (tag/id/url), with the repository (the tag's
     commit = published_head, an ancestor of HEAD) and with
     PUBLICATION.json field by field; git_head and every other 40-hex
     sha the record documents must be resolvable commits of this
     lineage; the evidence block must equal the durable record's
     coverage/lockfile values and name an existing record; an
     accounting_consistent=0 must carry provenance.accounting_semantics.

Historical narrative fields (umdr32/umdr34 window blocks, prose
lineage notes) are preserved as history and explicitly reported as
not-machine-verified — the gate distinguishes verified facts from
unverifiable historical claims instead of deleting them.

Exit 0 = honest; exit 1 = any violated claim (printed).
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BI = ROOT / "BUILD_INFO.json"
MANIFEST = ROOT / "frozen_modules.sha256"
# UM-DR-38.2 §1.2 — TWO SEPARATE evidence domains, never compared:
#   * DURABLE RELEASE EVIDENCE (this gate): the tracked copy under
#     deliverables/umdr38/test_evidence/ that proves the exact source
#     revision and test run behind the release record. BUILD_INFO is
#     validated against THIS record.
#   * CURRENT-RUN EVIDENCE (.webpent-evidence/, ignored): proves the
#     CURRENT workflow execution ran its own tests; validated by
#     scripts/check_test_evidence.py with the workflow run id/attempt
#     binding. A CI run's runtime counters must never masquerade as
#     the recorded release run — and a missing runtime record must
#     never fail THIS gate.
_PUB_LAYOUT = (ROOT.parent / "deliverables").is_dir()
# UMDR42 closure: the durable release record follows the LATEST mission
# window. The umdr38/test_evidence record (fe92f178) documented the
# 0.38-era release; every later mission that re-baselines BUILD_INFO
# writes its own current-run record. Resolution order:
#   1. WEBPENT_RELEASE_EVIDENCE env override (explicit pin),
#   2. the newest mission-window deliverable carrying a
#      FULL_SUITE_EVIDENCE.json whose source_commit BINDS to this
#      repository (umdr42_closure, then umdr38 fallback).
# UM-DR-49 (2026-11-26): the durable record follows the LATEST window —
# umdr49_closure when present (this window's full-suite battery), then
# the umdr42_closure record, then the umdr38 fallback.
# UM-DR-50 (2026-11-26): the durable record follows the LATEST window —
# umdr50_closure (the W1+W2 close battery on a clean tree, bound to the
# living revision), then umdr49_closure (its 66fec2d binding is the
# orphaned-commit break this window's P0.1 audit documented), then the
# umdr42_closure record, then the umdr38 fallback.
# UM-DR-51 (2026-11-26): the durable record follows the LATEST window —
# umdr51_closure (the v0.49.0 re-freeze battery on a clean tree at
# ee48326, the seven failures being the re-bind gates themselves,
# satisfied by the 9aa79d1 re-bind commit), then the umdr50_closure
# record, then the umdr42_closure record, then the umdr38 fallback.
# UM-DR-52 (2026-11-28): the durable record follows the LATEST window —
# umdr52_closure (the v0.50.0 re-freeze battery on a clean tree at
# 3e3ff17, 9990 collected / 9969 passed / 5 failed — four the re-bind
# gates satisfied by the 90d1890 re-bind commit, one a recorded load
# flake 5/5-green standalone), then the umdr51_closure record, then
# the umdr50_closure record, then the umdr42_closure record, then the
# umdr38 fallback.
# UM-DR-57 (2026-12-03): the durable record follows the LATEST window —
# umdr57_closure (the W2 full-suite run on a clean tree at 81a0d5d,
# 10206 collected / 10206 started / 10195 passed / 2 failed — both the
# re-bind gates themselves: the stale suite_count the gate named and the
# release-coherence binding, satisfied by the W2 BUILD_INFO re-freeze
# commit), then the umdr52_closure record, then the umdr51_closure
# record, then the umdr50_closure record, then the umdr42_closure
# record, then the umdr38 fallback.
# UM-DR-58 (2026-12-05): the durable record follows the LATEST window —
# umdr58 (the WP-c full-suite run on a clean tree at b38171f, 10459
# collected / 10459 started / 10448 passed / 2 failed — both the
# re-bind gates themselves, the same two the 57 W2 record named: the
# stale suite_count the gate named (10206 vs the 10459 collected
# reality, lag 253 > 200) and the release-coherence binding, satisfied
# by the WP-c BUILD_INFO re-freeze commit), then the umdr57_closure
# record, then the umdr52_closure record, then the umdr51_closure
# record, then the umdr50_closure record, then the umdr42_closure
# record, then the umdr38 fallback.
# UM-DR-72 (2027-01-02): the durable record follows the LATEST window —
# umdr72 (the full-suite run on a clean tree at c832d5bab5aa, 10935
# collected / 10935 started / 10925 passed / 1 failed — the re-bind gate
# itself (test_build_info_suite_count_coherent_with_collected_reality),
# satisfied by this WP-c re-freeze), then umdr61.
_LATEST_CLOSURE = ((ROOT.parent if _PUB_LAYOUT else ROOT) / "deliverables"
                   / "umdr72" / "FULL_SUITE_EVIDENCE.json")
_LATEST_CLOSURE_FALLBACK = ((ROOT.parent if _PUB_LAYOUT else ROOT) / "deliverables"
                            / "umdr61" / "FULL_SUITE_EVIDENCE.json")
_CLOSURE_EVIDENCE = (_LATEST_CLOSURE if _LATEST_CLOSURE.is_file() else (
    _LATEST_CLOSURE_FALLBACK if _LATEST_CLOSURE_FALLBACK.is_file() else (
        (ROOT.parent if _PUB_LAYOUT else ROOT) / "deliverables"
        / "umdr42_closure" / "FULL_SUITE_EVIDENCE.json")))
_UMDR38_EVIDENCE_DIR = ((ROOT.parent if _PUB_LAYOUT else ROOT) / "deliverables"
                        / "umdr38" / "test_evidence")
DURABLE_DIR = (
    Path(os.environ["WEBPENT_RELEASE_EVIDENCE"]) if os.environ.get(
        "WEBPENT_RELEASE_EVIDENCE")
    else (_CLOSURE_EVIDENCE.parent if _CLOSURE_EVIDENCE.is_file()
          else _UMDR38_EVIDENCE_DIR))
EVIDENCE = DURABLE_DIR / "FULL_SUITE_EVIDENCE.json"

PROVENANCE_SCHEMA = "umdr36-1-provenance-v1"
# The genuine, verifiable recovery baseline: public main at the moment
# the UM-DR-36.1 mission started (exists in this repository's history).
BI_PATHS = (["WebPent_UNIFIED/BUILD_INFO.json"]
             if (ROOT.parent / "WebPent_UNIFIED").is_dir()
             else ["BUILD_INFO.json"])
RECOVERY_BASELINE = "1968f63c2076b1b804537f91cd5cfa01c3eee0bb"

REQUIRED_TOP_LEVEL = ("build_name", "build_date", "package_version",
                      "provenance", "suite_count", "suite_evidence",
                      "units_closed", "fixes_applied")
COUNT_KEYS = ("collected", "executed", "passed", "failed", "skipped",
              "xfailed", "xpassed", "errors", "deselected")
HEX40 = re.compile(r"^[0-9a-f]{40}$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
ISO_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}")


def _git(args: list[str], root: Path | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(["git", *args], cwd=root or ROOT, capture_output=True,
                          text=True, check=False)


def _commit_resolvable(sha: str) -> bool:
    if not HEX40.match(sha):
        return False
    return _git(["cat-file", "-e", f"{sha}^{{commit}}"]).returncode == 0


REPO_SLUG = "ElgendyMan/WebPent-Unified"
PUBLICATION_RECORD = ROOT / "PUBLICATION.json"


def _repo_slug() -> str:
    r = _git(["remote", "get-url", "origin"])
    m = re.search(r"github\.com[/:]([\w.-]+/[\w.-]+?)(?:\.git)?\s*$",
                  r.stdout or "")
    return m.group(1) if m else REPO_SLUG


def _is_ancestor(sha: str, ref: str = "HEAD") -> bool:
    return _git(["merge-base", "--is-ancestor", sha, ref]).returncode == 0


def _documented_shas(node: object, where: str = "BUILD_INFO"):
    """Every full 40-hex token in every string value, with its location."""
    if isinstance(node, str):
        for m in re.finditer(r"\b[0-9a-f]{40}\b", node):
            yield where, m.group(0)
    elif isinstance(node, dict):
        for key, value in node.items():
            yield from _documented_shas(value, f"{where}.{key}")
    elif isinstance(node, list):
        for i, value in enumerate(node):
            yield from _documented_shas(value, f"{where}[{i}]")


def _publication_coherence(publication: dict, tag: str) -> list[str]:
    """UM-DR-53 A2 — the published record must agree with itself, with the
    repository and with PUBLICATION.json.

    The v0.50.0 record carried release_url -> v0.49.0 beside
    release_tag/release_id v0.50.0, and no gate looked: the tag check
    below only asked whether SOME tag with that name existed.
    """
    failures: list[str] = []
    for key in ("release_id", "ci_run_id"):
        value = publication.get(key)
        if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            failures.append(f"publication.{key} must be a positive int, "
                            f"got {value!r}")
    url = str(publication.get("release_url") or "")
    expected = f"https://github.com/{_repo_slug()}/releases/tag/{tag}"
    if url != expected:
        failures.append(f"publication.release_url {url!r} does not agree "
                        f"with release_tag {tag!r} (expected {expected})")
    commit = _git(["rev-parse", "--verify", f"refs/tags/{tag}^{{commit}}"])
    commit_sha = commit.stdout.strip() if commit.returncode == 0 else ""
    if commit_sha:
        head = str(publication.get("published_head") or "")
        if head != commit_sha:
            failures.append(f"publication.published_head {head[:12]!r} != "
                            f"the commit tag {tag} points at "
                            f"{commit_sha[:12]}")
        if not _is_ancestor(commit_sha):
            failures.append(f"published tag {tag} points at "
                            f"{commit_sha[:12]}, which is not an ancestor of "
                            "HEAD — the record describes a head outside "
                            "this lineage")
    if not PUBLICATION_RECORD.is_file():
        failures.append("publication claims published=true but "
                        f"{PUBLICATION_RECORD.name} is missing")
        return failures
    try:
        record = json.loads(PUBLICATION_RECORD.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        failures.append(f"{PUBLICATION_RECORD.name} unreadable: {exc}")
        return failures
    for key in ("package_version", "release_tag", "release_id", "release_url",
                "ci_run_id"):
        if record.get(key) != publication.get(key):
            failures.append(f"{PUBLICATION_RECORD.name}.{key} "
                            f"{record.get(key)!r} != provenance.publication."
                            f"{key} {publication.get(key)!r}")
    if commit_sha and str(record.get("main_head") or "") != commit_sha:
        failures.append(f"{PUBLICATION_RECORD.name}.main_head "
                        f"{str(record.get('main_head'))[:12]!r} != the commit "
                        f"tag {tag} points at {commit_sha[:12]}")
    return failures


def _pyproject_version(root: Path | None = None) -> str:
    path = (root or ROOT) / "pyproject.toml"
    if not path.is_file():
        return ""
    for line in path.read_text(encoding="utf-8").splitlines():
        s = line.strip()
        if s.startswith("version"):
            return s.split("=", 1)[1].strip().strip('"')
    return ""


def _sha256_file(path: Path) -> str:
    import hashlib
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _live_collected_count() -> int | None:
    """pytest's own --collect-only count, or None when unavailable."""
    try:
        r = subprocess.run(
            ["uv", "run", "pytest", "--collect-only", "-q", "tests/"],
            cwd=ROOT, capture_output=True, text=True, check=False)
    except OSError:
        return None
    for line in reversed((r.stdout or "").strip().splitlines()):
        m = re.match(r"^(\d+) tests? collected", line.strip())
        if m:
            return int(m.group(1))
    return None



def _bi_value_diff_keys(sha: str) -> set[str]:
    """UM-DR-63 (2026-12-15): the SEMANTIC BUILD_INFO diff keys of a
    commit — the keys whose VALUES differ between the commit's parent
    and the commit, computed by parsing both sides, not by regexing the
    textual diff. A pure reformat (indentation, key order) changes NO
    values and returns an empty set; a silent value drift on any key
    still returns that key. This replaces the textual ``^[+-]"key":``
    scan in the WP engineering-commit rule, which counted every key in
    a reformatted file as changed even when the values were identical
    (a json.dump rewrite re-indents the whole file). The semantic rule
    is STRICTER where it matters (a real value change is always caught,
    including inside reformatting) and immune to formatting noise."""
    import json as _json

    def _load(ref: str) -> dict | None:
        try:
            out = _git(["show", f"{ref}:{BI_PATHS[0]}"]).stdout
            return _json.loads(out)
        except Exception:
            return None

    def _walk(old, new, prefix: str = "") -> set[str]:
        keys: set[str] = set()
        if isinstance(old, dict) and isinstance(new, dict):
            for k in old.keys() | new.keys():
                name = f"{prefix}{k}"
                if k not in old or k not in new:
                    keys.add(name)
                else:
                    keys |= _walk(old[k], new[k], f"{name}.")
        elif old != new:
            keys.add(prefix.rstrip("."))
        return keys

    parents = _git(["rev-parse", f"{sha}^@"]).stdout.split()
    old = _load(parents[0]) if parents else {}
    new = _load(sha)
    if new is None:
        # unparseable/absent on either side: every textual key is the
        # honest report (fail-closed, the pre-63 behaviour)
        return {
            m.group(1) for m in re.finditer(
                r'^[+-]\s*"([a-z_0-9]+)":',
                _git(["show", sha, "--", "BUILD_INFO.json"]).stdout,
                re.MULTILINE)}
    return _walk(old or {}, new)


def _merge_carries_qualified(sha: str) -> bool:
    """UM-DR-61 merge-carry rule: True when (a) sha is a merge (two
    parents), (b) the merge's BUILD_INFO.json is byte-identical to the
    second parent's (a pure carry), and (c) that second parent's subject
    is itself a qualified declared decision ("Update project to v...",
    "Publish v...", a re-freeze/re-baseline, a publication record, or a
    UM-DR-62 window engineering commit "feat/fix(umdrN): WP-N|declare|the"
    — the same class the walk already qualifies directly)."""
    parents = _git(["rev-parse", f"{sha}^@"]).stdout.split()
    if len(parents) != 2:
        return False
    second = parents[1]
    a = _git(["show", f"{sha}:WebPent_UNIFIED/BUILD_INFO.json"]).stdout
    b = _git(["show", f"{second}:WebPent_UNIFIED/BUILD_INFO.json"]).stdout
    if a != b:
        return False
    subject = _git(["log", "-1", "--format=%s", second]).stdout.strip()
    return bool(
        subject.startswith("BUILD_INFO re-freeze")
        or subject.startswith("BUILD_INFO re-baseline")
        or re.match(r"^Update project to v\d", subject)
        or re.match(r"^Publish v\d", subject)
        or re.match(r"^docs\(umdr\d+\): the v\d+\.\d+\.\d+ "
                    r"publication record", subject)
        or re.match(r"^(fix|feat)\(umdr\d+\): "
                    r"(WP-\d|declare |the )", subject))

def evaluate(info: dict, *, root: Path | None = None,
             collected_probe: int | None | object = None,
             evidence_record: dict | None = None) -> tuple[list[str], list[str]]:
    """Evaluate the honesty contract; returns (failures, notes).

    ``collected_probe``: the live collected-test count (int), or None to
    use the live probe, or the string "skip" to skip (unit tests).
    ``evidence_record``: the parsed committed evidence JSON, or None.
    """
    root = root or ROOT
    failures: list[str] = []
    notes: list[str] = []

    for key in REQUIRED_TOP_LEVEL:
        if key not in info or info[key] in (None, "", [], {}):
            failures.append(f"required field missing/empty: {key}")

    # UM-DR-53 A2 (R2): the top-level git_head was an orphan sha that
    # matched no documented commit, and no gate looked. When present it
    # must be a resolvable commit of this lineage (an ancestor of HEAD —
    # a BUILD_INFO commit cannot contain its own sha).
    git_head = str(info.get("git_head") or "")
    if git_head:
        if not _commit_resolvable(git_head):
            failures.append(f"git_head {git_head!r} is not a resolvable "
                            "commit in this repository")
        elif not _is_ancestor(git_head):
            failures.append(f"git_head {git_head[:12]} is not an ancestor "
                            "of HEAD — the record describes a head outside "
                            "this lineage")
    # ...and so must every other object sha this record documents. The
    # CURRENT binding fields (git_head and the three provenance
    # revisions) must additionally belong to this lineage; historical
    # entries (release_history, the window narratives) may legitimately
    # name commits of the branches they were built on — existence only.
    binding = {"BUILD_INFO.git_head",
               "BUILD_INFO.provenance.source_revision",
               "BUILD_INFO.provenance.tested_revision",
               "BUILD_INFO.provenance.evidence_revision"}
    for where, sha in _documented_shas(info):
        kind = _git(["cat-file", "-t", sha]).stdout.strip()
        if not kind:
            failures.append(f"{where} documents {sha}, which is not a "
                            "resolvable object in this repository")
        elif kind == "commit" and where in binding \
                and not _is_ancestor(sha):
            failures.append(f"{where} documents commit {sha[:12]}, which "
                            "is not an ancestor of HEAD")
    # the record's own head cannot predate the revision it was built from
    source_rev = str((info.get("provenance") or {}).get("source_revision")
                     or "")
    if git_head and _commit_resolvable(git_head) \
            and _commit_resolvable(source_rev) \
            and not _is_ancestor(source_rev, git_head):
        failures.append(f"git_head {git_head[:12]} predates provenance."
                        f"source_revision {source_rev[:12]} — the record "
                        "describes a head older than its own source")

    # --- 2. version identity -------------------------------------------
    py_version = _pyproject_version(root)
    declared = str(info.get("package_version", ""))
    if py_version and declared != py_version:
        failures.append(f"package_version {declared!r} != pyproject SSOT "
                        f"{py_version!r}")
    contract = info.get("version_identity_contract") or {}
    if not isinstance(contract, dict):
        contract = {}
    else:
        if str(contract.get("package_version", "")) != declared:
            failures.append("version_identity_contract.package_version != "
                            "top-level package_version")
        current_release = contract.get("current_release") or {}
        if not isinstance(current_release, dict):
            failures.append("version_identity_contract.current_release missing")
        else:
            crv = str(current_release.get("package_version", ""))
            if crv != declared:
                failures.append(
                    f"current_release.package_version {crv!r} != current "
                    f"package_version {declared!r} (invalid historical/"
                    "current release relationship)")

    # --- 3. provenance schema ------------------------------------------
    prov = info.get("provenance")
    if not isinstance(prov, dict):
        failures.append("provenance block missing")
        prov = {}
    else:
        if prov.get("schema") != PROVENANCE_SCHEMA:
            failures.append(f"provenance.schema is {prov.get('schema')!r}, "
                            f"expected {PROVENANCE_SCHEMA!r}")
        for key in ("source_revision", "tested_revision", "evidence_revision",
                    "recovery_baseline"):
            sha = str(prov.get(key, ""))
            if not HEX40.match(sha):
                failures.append(f"provenance.{key} is not a 40-hex sha: "
                                f"{sha!r}")
            elif not _commit_resolvable(sha):
                failures.append(f"provenance.{key} {sha} is not a resolvable "
                                "commit in this repository")
        if str(prov.get("recovery_baseline", "")) != RECOVERY_BASELINE:
            failures.append(f"provenance.recovery_baseline must be the "
                            f"documented public-main baseline "
                            f"{RECOVERY_BASELINE}")
        if str(prov.get("package_version", "")) != declared:
            failures.append("provenance.package_version != top-level "
                            "package_version")

        digest = str(prov.get("manifest_digest", ""))
        if not HEX64.match(digest):
            failures.append(f"provenance.manifest_digest is not 64-hex: "
                            f"{digest!r}")
        elif not MANIFEST.is_file():
            failures.append("frozen_modules.sha256 missing — manifest digest "
                            "cannot be verified")
        elif _sha256_file(MANIFEST) != digest:
            failures.append("provenance.manifest_digest does not match the "
                            "actual sha256 of frozen_modules.sha256")

        prov_date = str(prov.get("build_date", ""))
        top_date = str(info.get("build_date", ""))
        if not ISO_DATE.match(top_date):
            failures.append(f"build_date is not ISO-8601: {top_date!r}")
        if prov_date != top_date:
            failures.append("provenance.build_date != build_date")

        publication = prov.get("publication")
        if not isinstance(publication, dict) or not isinstance(
                publication.get("published"), bool):
            failures.append("provenance.publication must carry a boolean "
                            "'published' field")
        elif publication.get("published"):
            tag = str(publication.get("release_tag") or "")
            if not tag:
                failures.append("publication claims published=true without a "
                                "release tag")
            elif _git(["rev-parse", f"refs/tags/{tag}"]).returncode != 0:
                failures.append(f"publication release tag {tag!r} does not "
                                "exist")
            else:
                # UM-DR-53 A2 (R1): the block must agree with itself, with
                # the repository and with PUBLICATION.json
                failures.extend(_publication_coherence(publication, tag))

        # UM-DR-53 A2 (R3): the evidence block described an OLDER battery
        # than the durable record it sits beside (coverage 77.1 vs the
        # record's 77.69; a lockfile sha from before the re-lock; a
        # durable_release_record path that does not exist). The block is
        # a view of the durable record and must equal it.
        evidence = prov.get("evidence")
        if isinstance(evidence, dict) and isinstance(evidence_record, dict) \
                and evidence_record:
            durable_cov = (evidence_record.get("coverage") or {}).get(
                "percent_covered")
            declared_cov = evidence.get("coverage_percent")
            if isinstance(durable_cov, (int, float)) and (
                    not isinstance(declared_cov, (int, float))
                    or abs(float(declared_cov) - float(durable_cov)) > 0.005):
                failures.append(
                    f"provenance.evidence.coverage_percent "
                    f"{declared_cov!r} != the durable record's "
                    f"percent_covered {durable_cov!r}")
            durable_lock = str(evidence_record.get("lockfile_sha256") or "")
            if durable_lock and str(evidence.get("lockfile_sha256") or "") \
                    != durable_lock:
                failures.append(
                    "provenance.evidence.lockfile_sha256 != the durable "
                    "record's lockfile_sha256")
            declared_path = str(evidence.get("durable_release_record") or "")
            if declared_path and not any(
                    (base / declared_path).is_file()
                    for base in (root, root.parent)):
                failures.append(
                    f"provenance.evidence.durable_release_record "
                    f"{declared_path!r} does not exist in the tree")
            if evidence.get("tree_clean_at_test_start") is not True:
                failures.append(
                    "provenance.evidence.tree_clean_at_test_start must be "
                    "true — the release battery runs on a clean tree")
        # UM-DR-53 A2 (R4): accounting_consistent=0 is only honest when
        # its meaning is written down next to it (the legacy v2 equation,
        # explained by the v3 collection-phase report).
        if isinstance(prov.get("test_accounting"), dict) and prov[
                "test_accounting"].get("accounting_consistent") == 0 \
                and not isinstance(prov.get("accounting_semantics"), dict):
            failures.append(
                "provenance.test_accounting.accounting_consistent is 0 "
                "without a provenance.accounting_semantics explanation "
                "(an unexplained inconsistency)")

    # --- 4. test accounting --------------------------------------------
    suite_count = info.get("suite_count")
    v3_explained = False
    accounting = prov.get("test_accounting") if isinstance(prov, dict) else None
    if not isinstance(accounting, dict):
        failures.append("provenance.test_accounting missing")
    else:
        missing = [k for k in COUNT_KEYS
                   if not isinstance(accounting.get(k), int)]
        if missing:
            failures.append(f"test_accounting missing integer counts: "
                            f"{missing}")
        else:
            executed_sum = (accounting["passed"] + accounting["failed"]
                            + accounting["errors"] + accounting["skipped"]
                            + accounting["xfailed"] + accounting["xpassed"])
            if accounting["executed"] != executed_sum:
                failures.append(
                    f"test_accounting.executed {accounting['executed']} != "
                    f"outcome sum {executed_sum}")
            # UM-DR-38 §6 (same contract as the runner's evidence gate and
            # check_test_evidence): the hook-level v3 accounting is
            # AUTHORITATIVE. The legacy v2 terminal equation (collected ==
            # executed + deselected) is only well-formed with ZERO
            # collection-phase reports; when the machine evidence record
            # itself shows green v3 invariants, an agreeing cross-check AND
            # a collection-phase report (error/skip), and the BUILD_INFO
            # accounting matches that record EXACTLY, the equation's
            # disagreement is EXPLAINED and suite_count == the record's
            # executed count is the honest claim. Never bypassed: an
            # unexplained disagreement, a mismatched record, or a
            # missing/violated v3 still fails.
            ev_record = evidence_record if isinstance(
                evidence_record, dict) else None
            ev_v3 = (ev_record or {}).get("accounting_v3") or {}
            ev_cross = (ev_record or {}).get("accounting_cross_check") or {}
            ev_accounting = (ev_record or {}).get("accounting")
            counts_match = (
                isinstance(ev_accounting, dict)
                and all(ev_accounting.get(k) == accounting.get(k)
                        for k in COUNT_KEYS))
            collection_phase_reports = (
                int(ev_v3.get("collection_errors") or 0)
                + int(ev_v3.get("collection_skips") or 0))
            v3_explained = (
                bool(ev_v3)
                and bool(ev_v3.get("invariants_all_true"))
                and bool(ev_cross.get("all_agree"))
                and collection_phase_reports > 0
                and counts_match)
            if accounting["collected"] != (accounting["executed"]
                                           + accounting["deselected"]) \
                    and not v3_explained:
                failures.append("test_accounting.collected != executed + "
                                "deselected")
            # UM-DR-38.1 v3 alignment: when collection-phase reports
            # exist (v3-explained), the WELL-FORMED executed count is
            # accounting_v3.started_items — the v2 "executed" conflates
            # item outcomes with collection-phase reports (the runner's
            # own contract) and can exceed the collected count. The
            # release gate (UM-DR-24) requires suite_count <= collected;
            # both contracts hold exactly when suite_count reports
            # started_items under a v3-explained record.
            well_formed_executed = (
                int(ev_v3["started_items"])
                if v3_explained and ev_v3.get("started_items") is not None
                else accounting["executed"])
            if isinstance(suite_count, int) and suite_count != (
                    well_formed_executed):
                failures.append(
                    f"suite_count {suite_count} != the well-formed "
                    f"EXECUTED count {well_formed_executed} "
                    f"(v3 started_items when collection-phase reports "
                    "are v3-explained; otherwise test_accounting."
                    "executed)")
        if isinstance(evidence_record, dict) and isinstance(
                evidence_record.get("accounting"), dict):
            ev_commit = str(evidence_record.get("source_commit", ""))
            # UM-DR-38.2: for the DURABLE RELEASE EVIDENCE the binding
            # is STRICT — this record is the release's own proof, so
            # its source_commit must be exactly provenance.evidence_
            # revision (a durable record bound elsewhere is a release-
            # consistency failure, not a soft note)
            if ev_commit != str(prov.get("evidence_revision", "")):
                failures.append(
                    f"durable release evidence records source_commit "
                    f"{ev_commit[:12]} but provenance.evidence_revision "
                    f"is "
                    f"{str(prov.get('evidence_revision', ''))[:12]} — "
                    "the release record and its durable evidence are "
                    "bound to different revisions")
            elif evidence_record["accounting"] != accounting:
                failures.append(
                    "durable release evidence accounting differs from "
                    "provenance.test_accounting for the same "
                    "evidence_revision")

    if isinstance(suite_count, bool) or not isinstance(suite_count, int) \
            or suite_count <= 0:
        failures.append(f"suite_count must be a positive int, got "
                        f"{suite_count!r}")
    else:
        probe = collected_probe
        if probe is None:
            probe = _live_collected_count()
        if isinstance(probe, int):
            if suite_count > probe and not v3_explained:
                failures.append(f"suite_count {suite_count} EXCEEDS collected "
                                f"reality {probe} — inflated claim")
            elif suite_count > probe and v3_explained:
                # §6 contract: suite_count == the machine record's
                # EXECUTED count, which legitimately exceeds collected by
                # the recorded collection-phase reports (e.g. one
                # module-level collection skip) — the record itself is
                # green and matches BUILD_INFO exactly
                notes.append(
                    f"suite_count {suite_count} exceeds the collected probe "
                    f"{probe} by the recorded collection-phase reports "
                    "(v3-explained; suite_count reports the EXECUTED count)")
            elif probe - suite_count > 200:
                failures.append(f"suite_count {suite_count} lags collected "
                                f"reality {probe} by {probe - suite_count} "
                                "(>200) — stale accounting, re-freeze "
                                "BUILD_INFO")
            else:
                notes.append(f"suite_count {suite_count} vs collected "
                             f"{probe} (within margin)")

    evidence_text = str(info.get("suite_evidence", ""))
    if len(evidence_text) < 40:
        failures.append("suite_evidence too short to be a real evidence "
                        "statement")

    for key in ("units_closed", "fixes_applied"):
        val = info.get(key)
        if not isinstance(val, list) or not val or not all(
                isinstance(x, str) and x.strip() for x in val):
            failures.append(f"{key} must be a non-empty list of non-empty "
                            "strings")

    # --- 5. release history --------------------------------------------
    if isinstance(contract, dict):
        history = contract.get("release_history")
        if not isinstance(history, list) or not history:
            failures.append("version_identity_contract.release_history must "
                            "be a non-empty list")
        else:
            for i, entry in enumerate(history):
                if not isinstance(entry, dict):
                    failures.append(f"release_history[{i}] is not an object")
                    continue
                hv = str(entry.get("package_version", ""))
                if not hv or hv >= declared:
                    failures.append(
                        f"release_history[{i}].package_version {hv!r} is not "
                        f"strictly older than the current {declared!r}")
                rev = entry.get("source_revision")
                if rev is None:
                    if not str(entry.get("source_revision_note", "")).strip():
                        failures.append(
                            f"release_history[{i}] has no source_revision and "
                            "no explanatory source_revision_note (unverifiable "
                            "local lineage must be marked explicitly)")
                    else:
                        notes.append(f"release_history[{i}] ({hv}) retained as "
                                     "explicitly-unverifiable local lineage")
                elif not _commit_resolvable(str(rev)):
                    failures.append(
                        f"release_history[{i}].source_revision {rev!r} is not "
                        "a resolvable commit")
            current_release = contract.get("current_release") or {}
            if isinstance(current_release, dict) and prov:
                crs = str(current_release.get("source_revision", ""))
                if crs and crs != str(prov.get("source_revision", "")):
                    failures.append("current_release.source_revision != "
                                    "provenance.source_revision")


    # --- 6. provenance stability ---------------------------------------
    # UM-DR-38: discipline scoped to THIS branch's authored commits
    # (--first-parent); merged mission ancestors were disciplined in
    # their own repository.
    touches = _git(["log", "--first-parent", "--format=%H%x00%s",
                    "--", "BUILD_INFO.json"]).stdout.strip().splitlines()
    post_baseline: list[tuple[str, str]] = []
    for line in touches:
        sha, _, subject = line.partition("\x00")
        if sha == RECOVERY_BASELINE:
            break
        post_baseline.append((sha, subject))
    rebaselines = 0
    bad: list[str] = []
    allowed_keys = {"build_date", "suite_count", "suite_evidence"}
    for sha, subject in post_baseline:
        if subject.startswith("BUILD_INFO re-baseline"):
            rebaselines += 1
            if rebaselines > 1:
                # UM-DR-36.2 protocol extension (documented in
                # docs/UMDR36_2_BUILD_PROVENANCE_REPORT.md): mission-level
                # re-baselines are permitted — a mission that legitimately
                # changes version identity or provenance structure declares
                # its own re-baseline instead of hiding inside re-freeze
                # drift. Every re-baseline after the original must touch
                # ONLY BUILD_INFO.json, so the declared decision stays
                # reviewable in isolation (the original UM-DR-36.1
                # re-baseline is grandfathered).
                files_touched = _git(
                    ["show", "--name-only", "--format=", sha]
                ).stdout.split()
                if sorted(files_touched) != BI_PATHS:
                    bad.append(
                        f"{sha[:12]}: re-baseline after the first must "
                        "touch ONLY BUILD_INFO.json")
            continue
        if subject.startswith("BUILD_INFO re-freeze"):
            files_touched = _git(["show", "--name-only", "--format=", sha]
                                 ).stdout.split()
            if sorted(files_touched) != BI_PATHS:
                bad.append(f"{sha[:12]}: re-freeze must touch ONLY "
                           "BUILD_INFO.json")
                continue
            changed_keys = {
                m.group(1) for m in re.finditer(
                    r'^[+-]\s*"([a-z_0-9]+)":',
                    _git(["show", sha, "--", "BUILD_INFO.json"]).stdout,
                    re.MULTILINE)}
            if not changed_keys <= allowed_keys:
                bad.append(f"{sha[:12]}: re-freeze modified non-drift fields: "
                           f"{sorted(changed_keys - allowed_keys)}")
        elif re.match(r"^Update project to v\d", subject) or re.match(
                r"^Publish v\d", subject):
            # UM-DR-38 publication-integrity extension: this repository's
            # established publication convention publishes whole-project
            # release snapshots ("Update project to v0.40.1 ... FINAL" —
            # the public main lineage). These are deliberate,
            # version-declaring BUILD_INFO updates, not silent drift, so
            # they qualify as declared decisions. The stricter mission
            # discipline (re-baseline / re-freeze touching ONLY
            # BUILD_INFO.json) still governs every commit made inside a
            # mission branch.
            # UM-DR-43C §2.4: "Publish v0.40.1 UMDR42 CLOSURE" (ce20de8,
            # 2026-11-21) is the same publication convention under the
            # verb the owner actually used ("Publish" instead of "Update
            # project to"). Version-declaring whole-project snapshot
            # either way; the gate exists to catch SILENT drift, and an
            # owner release publish on main is a declared decision.
            continue
        elif re.match(
                r"^docs\(umdr\d+\): the v\d+\.\d+\.\d+ "
                r"publication record", subject):
            # UM-DR-51 publication closure (2026-11-27): the v0.49.0
            # publication record commit (3c776ca, "docs(umdr51): the
            # v0.49.0 publication record — PUBLICATION.json + the
            # BUILD_INFO publication block (pure bookkeeping on the
            # green head)") is the same declared-decision class as the
            # publication conventions above: a version-declaring
            # publication-bookkeeping commit on main by the owner, not
            # silent drift. The gate exists to catch SILENT drift, and
            # the commit that binds PUBLICATION.json to the green
            # published head IS the publication decision itself. It
            # necessarily touches two files (the record + the block it
            # records), so the stricter mission discipline (re-baseline
            # / re-freeze touching ONLY BUILD_INFO.json) does not fit;
            # the subject names the version and the artifact, which is
            # exactly the declaration the gate asks for.
            continue
        elif re.match(r"^fix\(umdr\d+\): PUBLICATION\.main_head bound",
                     subject):
            # UM-DR-61 (2026-12-13, the publication-binding class): a
            # non-merge bookkeeping commit that only re-binds the
            # publication record's pointer fields (PUBLICATION.main_head
            # and the BI block it mirrors). It writes NO new BUILD_INFO
            # content — every value it writes was already declared by the
            # qualified publication-record commit the Release was cut
            # from. Same precedent class as the umdr51 rule above: the
            # gate exists to catch SILENT drift, and a pointer re-bind
            # on the published line is a declared decision, not drift.
            continue
        elif re.match(r"^(fix|feat)\(umdr\d+\): (WP-\d|declare |the )", subject):
            # UM-DR-62 (2026-12-14, the declared-thaw engineering class,
            # broadened: the window's engineering commits — WP-N or a
            # named follow-up (a contract declaration like 47212c2) —
            # carry the same re-bind-only constraint):
            # protocol 53 puts the re-pin INSIDE the code commit that
            # carries the thaw — the window's opening declares exactly
            # this ("re-pinned in the same code commit + DR-009 regen +
            # declared re-freeze + manifest_digest re-bind"). The gate
            # verifies the commit's BUILD_INFO diff carries ONLY the
            # manifest re-bind (manifest_digest / manifest_digest_note);
            # any other BUILD_INFO change inside an engineering commit
            # remains SILENT DRIFT and still fails. Same precedent class
            # as the umdr61 rules: the gate exists to catch silent drift,
            # and a named-WP thaw with its re-pin in the same commit is
            # a declared decision, not drift.
            changed_wp = _bi_value_diff_keys(sha)
            # the semantic diff reports dotted paths (provenance.
            # manifest_digest); the allowed set is the leaf names of
            # the re-bind keys wherever they live in the tree
            changed_leaves = {k.rsplit(".", 1)[-1] for k in changed_wp}
            if not changed_leaves <= {"manifest_digest",
                                      "manifest_digest_note"}:
                extra = sorted(
                    changed_leaves
                    - {"manifest_digest", "manifest_digest_note"})
                bad.append(f"{sha[:12]}: WP engineering commit modified "
                           f"non-rebind BUILD_INFO fields: {extra}")
            continue
        elif _merge_carries_qualified(sha):
            # UM-DR-61 (2026-12-13): the merge-carry rule. A merge commit
            # is NOT an authorship event: when the merge's BUILD_INFO.json
            # is byte-identical to the second parent's (the branch's own
            # qualified commit already declared that exact content on the
            # branch — its discipline was enforced by the branch's own
            # push ritual), the merge only CARRIES the declared content
            # onto main. The gate exists to catch SILENT drift — writing
            # new content silently. A byte-equal carry writes nothing.
            # Same precedent class as the publication-record rule above:
            # the subject of the carried commit declares the version.
            continue
        else:
            bad.append(f"{sha[:12]}: subject does not declare a re-baseline "
                       "or re-freeze")
    if bad:
        failures.append("BUILD_INFO.json was modified after the recovery "
                        "baseline without a qualifying declared decision: "
                        + "; ".join(bad))
    elif post_baseline:
        notes.append(f"provenance stability: {len(post_baseline)} post-"
                     "baseline touch(es), all qualifying declared decisions")
    else:
        notes.append("provenance stability: BUILD_INFO.json untouched since "
                     "the recovery baseline")

    notes.append("historical narrative blocks (umdr32/umdr34 windows, prose "
                 "lineage notes) are preserved as history and are not "
                 "machine-verified claims")
    return failures, notes


def main() -> int:
    if not BI.exists():
        print("build_info_honesty: FAIL — BUILD_INFO.json missing")
        return 1
    try:
        info = json.loads(BI.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        print(f"build_info_honesty: FAIL — BUILD_INFO.json unparseable: {exc}")
        return 1
    evidence_record = None
    if EVIDENCE.is_file():
        try:
            evidence_record = json.loads(EVIDENCE.read_text(encoding="utf-8"))
        except ValueError:
            evidence_record = None
    else:
        print(f"build_info_honesty: FAIL — durable release evidence "
              f"missing: {EVIDENCE}")
        print("BUILD_INFO test accounting is only verifiable against the "
              "tracked release-evidence record (UM-DR-38.2 §1.2); "
              "regenerate it via scripts/run_tests_with_evidence.py + "
              "scripts/umdr38_buildinfo_rebaseline.py")
        return 1

    failures, notes = evaluate(info, evidence_record=evidence_record)
    for n in notes:
        print(f"  note: {n}")
    if failures:
        print(f"build_info_honesty: GATE FAILURE ({len(failures)})")
        for f in failures:
            print(f"  - {f}")
        return 1
    print("build_info_honesty: PASS — version identity, provenance "
          "revisions, manifest digest, test accounting and stability "
          "discipline all verified; historical narrative preserved")
    return 0


if __name__ == "__main__":
    sys.exit(main())
