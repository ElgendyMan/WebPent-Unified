#!/usr/bin/env python3
"""UM-DR-58 window — re-freeze the manifest (the declared thaws).

Follows the declared-refreeze convention (refreeze_manifest_umdr57.py and
its 50+ precedents): every thawed file's change was verified BEFORE this
re-pin — the window's own contract suites, named per round below.

Declared by this window (deliverables/umdr58/DRIFT_REGISTER.md, D0/D2/D3/D6):
  RE-PINNED:
    1. src/webpent/models/proof_bundle.py — round 1 (WP-b, P0-1 report
       trust): the authenticity key LIFECYCLE belongs to the canonical seal
       (`_compute_authenticity_tag` consults the key ring first and
       `verify_seal` verifies with the key the bundle NAMES; the ring-less
       path is byte-for-byte the old behavior). Proof:
       tests/test_umdr58_report_proof_gate.py (the key-lifecycle class and
       the seal class) + tests/team1_acceptance/test_hmac_proof_authority.py
       + tests/test_umdr35_confirmation_authority.py.
    2. src/webpent/shared/engagement_scope.py — round 2 (WP-c, P0-2):
       OriginPolicy gains per-entry exclusions + the window measured at
       decision time; bind_operator_authorization fills
       scope_fingerprint/authorization_context_id; strict mode refuses the
       bare-URL setter; assert_scope_origin is the tool preflight.
    3. src/webpent/workers/pentest_worker.py — round 2 (WP-c): the run and
       resume launch paths bind through _bind_launch_engagement
       (fail-closed on a configured-but-invalid manifest).
    4. src/webpent/tools/exploitation/sqlmap.py — round 2 (WP-c): the
       preflight applies the full origin decision before the subprocess.
    5. src/webpent/tools/exploitation/dalfox.py — round 2 (WP-c): the
       same preflight upgrade.
  NEW PIN (a scope completion, NOT a thaw; never frozen before):
    6. src/webpent/utils/audit_keys.py — round 1 (WP-b): the key-ring
       parsing, seal/verify and trust-label module (environment only; no
       file or network I/O). Proof: tests/test_umdr58_report_proof_gate.py.
    7. src/webpent/shared/operator_authorization.py — round 2 (WP-c): the
       operator authorization manifest layer (parse, verify, env loading;
       one manifest file read; no network). Proof:
       tests/test_umdr58_scope_transport_conformance.py.
  REMOVED STALE ENTRIES: NONE.
"""
from __future__ import annotations

import hashlib
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
MANIFEST = REPO / "frozen_modules.sha256"

UMDR58_REPINNED_FILES = (
    # round 1 (WP-b, report trust): the authenticity key lifecycle
    "src/webpent/models/proof_bundle.py",
    # round 2 (WP-c, scope-to-transport): the declared thaws — the ONE
    # chokepoint, the worker's launch binding, and the two subprocess
    # tool preflights. Proof: tests/test_umdr58_scope_transport_conformance.py
    # (63) + the 39 engagement-scope-dependent suites (1091 after the
    # three dalfox fixtures were corrected to declare the exact origin
    # they scan — the transport decision had always denied a bare host
    # on a non-default port, UM-DR-34 §3.3).
    "src/webpent/shared/engagement_scope.py",
    "src/webpent/workers/pentest_worker.py",
    "src/webpent/tools/exploitation/sqlmap.py",
    "src/webpent/tools/exploitation/dalfox.py",
)

UMDR58_NEW_PINS: tuple[str, ...] = (
    # round 1 (WP-b, report trust): the key-ring module
    "src/webpent/utils/audit_keys.py",
    # round 2 (WP-c, scope-to-transport): the operator authorization
    # manifest layer (parse/verify/env; one manifest file read, no network)
    "src/webpent/shared/operator_authorization.py",
)
UMDR58_REPINNED_ROUND_3 = (
    # round 3 (WP-d, identity session vault + resume): the declared
    # thaws — the bound-session records in the vault, the seal +
    # descriptor at acquisition, and the explicit restore-or-name on
    # resume. Proof: tests/test_umdr58_identity_resume.py (13) + the
    # checkpoint-safety / redaction / acquisition suites (38).
    "src/webpent/auth/reauth_vault.py",
    "src/webpent/shared/identity_provisioning.py",
    "src/webpent/graph/checkpoints.py",
)
UMDR58_REPINNED_ROUND_4 = (
    # round 4 (WP-e, the minimum hard guardrails): the cumulative
    # reported-token ceiling + strict-cost mode, both enforced before
    # provider I/O. Proof: tests/test_umdr58_resource_guardrails.py
    # (13) + test_hunt_budget + test_umdr33_hard_budget_and_creds.
    # The D0's subprocess.py and http.py rows measured NOT needed /
    # not admissible — recorded "named, not used" (register D12), so
    # neither file is re-pinned here.
    "src/webpent/shared/llm.py",
    "src/webpent/config/settings.py",
)
UMDR58_REPINNED_ROUND_5 = (
    # round 5 (the v0.56.0 publication, the 57 E6 precedent): the
    # version SSOT re-bind thaws __init__.py (it carries __version__ and
    # is manifest-pinned) — re-pinned in the release commit itself.
    # Proof: the version-ssot gate + tests/test_umdr38_1_acceptance.py +
    # tests/test_umdr53_publication_coherence.py.
    "src/webpent/__init__.py",
)
UMDR58_REPINNED_FILES = UMDR58_REPINNED_FILES + UMDR58_REPINNED_ROUND_3 \
    + UMDR58_REPINNED_ROUND_4 + UMDR58_REPINNED_ROUND_5


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _load(path: Path) -> dict[str, str]:
    return {
        parts[1]: parts[0]
        for parts in (line.split(maxsplit=1)
                      for line in path.read_text(encoding="utf-8").splitlines() if line.strip())
    }


def main() -> int:
    if not MANIFEST.exists():
        print(f"[refreeze-umdr58] manifest missing: {MANIFEST}")
        return 1
    lines = MANIFEST.read_text(encoding="utf-8").splitlines()
    pinned = _load(MANIFEST)
    nonempty = [line for line in lines if line.strip()]
    if len(pinned) != len(nonempty):
        print("[refreeze-umdr58] duplicate manifest entries — abort")
        return 1

    changes: list[tuple[str, str, str]] = []
    new_pins: list[tuple[str, str]] = []

    for relpath in UMDR58_REPINNED_FILES:
        absolute = REPO / relpath
        if not absolute.is_file():
            print(f"[refreeze-umdr58] MISSING file: {relpath}")
            return 1
        new_hash = _sha256(absolute)
        old_hash = pinned.get(relpath)
        if old_hash is None:
            print(f"[refreeze-umdr58] NOT IN MANIFEST: {relpath}")
            return 1
        if old_hash == new_hash:
            print(f"[refreeze-umdr58] UNCHANGED (already pinned): {relpath}")
            continue
        pinned[relpath] = new_hash
        changes.append((relpath, old_hash, new_hash))

    for relpath in UMDR58_NEW_PINS:
        absolute = REPO / relpath
        if not absolute.is_file():
            print(f"[refreeze-umdr58] MISSING file: {relpath}")
            return 1
        new_hash = _sha256(absolute)
        old_hash = pinned.get(relpath)
        if old_hash is None:
            pinned[relpath] = new_hash
            new_pins.append((relpath, new_hash))
        elif old_hash != new_hash:
            print(f"[refreeze-umdr58] NEW PIN ALREADY DRIFTED: {relpath}")
            return 1

    if not changes and not new_pins:
        print("[refreeze-umdr58] nothing to do — manifest already current")
        return 0

    out_lines = [f"{digest}  {relpath}" for relpath, digest in pinned.items()]
    MANIFEST.write_text("\n".join(out_lines) + "\n", encoding="utf-8")

    verify = _load(MANIFEST)
    touched = {rel for rel, _, _ in changes} | {rel for rel, _ in new_pins}
    ok = all(verify[rel] == _sha256(REPO / rel) for rel in touched)
    for relpath, old, new in changes:
        print(f"[refreeze-umdr58] RE-PINNED {relpath}: {old[:12]} -> {new[:12]}")
    for relpath, digest in new_pins:
        print(f"[refreeze-umdr58] NEW PIN {relpath}: {digest}")
    print(f"[refreeze-umdr58] {len(changes)} re-pin(s) + {len(new_pins)} new "
          f"pin(s); entries {len(lines)} -> {len(out_lines)}; "
          f"verify={'OK' if ok else 'FAIL'}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
