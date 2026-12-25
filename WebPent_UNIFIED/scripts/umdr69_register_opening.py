#!/usr/bin/env python3
"""UM-DR-69 — append the window's OPENING entry to DRIFT_REGISTER.md.

Append-only: refuses to run twice. The candidate is the gap the umdr68-era
batteries measured first-hand (the job logs read on 2026-12-25 with the
restored token), not a carried-forward name: the register records it with
its evidence before any code is committed."""
from __future__ import annotations

from pathlib import Path

REGISTER = Path("/home/z/my-project/wt61/WebPent-Unified/WebPent_UNIFIED/DRIFT_REGISTER.md")
HEADING = "## UM-DR-69 — the operator-provisioned legal identity window (2026-12-25, opening entry)"

ENTRY = """

## UM-DR-69 — the operator-provisioned legal identity window (2026-12-25, opening entry)

**WP-1 — the gap the umdr68-era batteries measured first-hand (the job
logs read 2026-12-25), closed at the identity seam.** On both
no-registration labs the blind campaign measured:
`identity_acquisition status=BLOCKED
cause=registration_endpoint_not_discovered` (WebGoat and DVWA both),
`RESEARCH CAMPAIGN SKIPPED: no_hypotheses`, findings 0/0 in under five
seconds — while the labs' own legal logins (which the battery provisions
through the applications' own features) sat unused. The engine's
identity acquisition (UM-DR-57) is registration-only, so an application
without public self-registration is never tested behind the
authentication wall.

**The closure (three declared thaws, same-commit re-pinned —
scripts/refreeze_manifest_umdr69.py):**
`acquire_provisioned_identity` in
`src/webpent/shared/identity_acquisition.py` (login-only: the
application's OWN login function, discovered from the crawl through the
SAME generic semantic vocabulary, is the only function that ever
receives the operator's credentials; the session is measured on a
protected probe exactly like the synthetic path; `STATUS_ACQUIRED`,
cause `provisioned_legal_login`, the record's `channel` names the
path); the node's precedence in
`src/webpent/shared/identity_provisioning.py` (the provisioned identity
FIRST — it is the engagement's authorized identity — the synthetic path
the UNCHANGED fallback, a failed provisioned attempt carried in the
record's `provisioned_attempt`, never silently dropped; the session
sealed into the worker vault exactly like the synthetic path under the
report-safe `authorized-identity` label); and the ONE settings field in
`src/webpent/config/settings.py` (`authorized_identity_file`, env
`WEBPENT_AUTHORIZED_IDENTITY_FILE` — the operator's engagement-scoped
JSON file; default empty = the channel is OFF and a blind campaign
stays blind).

**The laws that do NOT change:** the operator's credentials live only
for the login request — never logged, never state, never sealed in a
record (the evidence carries field names, paths, status codes and
counts only); zero-knowledge intact (no application literal anywhere —
the credentials are the OPERATOR's data, not engine code); every
failure names its cause (`provisioned_login_failed:<outcome>`,
`login_endpoint_not_discovered`, `provisioned_identity_incomplete`,
`scope_not_declared`); the synthetic path is the unchanged fallback.

**Measured before the code (the pinned pre-window behavior):**
tests/test_umdr69_provisioned_identity.py guards the same crawl with
the channel OFF — BLOCKED at the battery's measured cause.

**The window's deliverables:**
deliverables/umdr69/PROVISIONED_IDENTITY_EVIDENCE.md,
EVIDENCE/provisioned_identity_matrix.{json,md} (scripts/umdr69_matrix.py),
tests/test_umdr69_provisioned_identity.py (12 tests),
scripts/refreeze_manifest_umdr69.py,
scripts/umdr69_regen_direct_io_inventory.py (DR-009: 1344 -> 1345,
pin 31 unchanged).

**Named residual (carried forward honestly):** the provisioned identity
REACHES the wall; the campaign behind it still depends on the
hypothesis supply — the api_issue transformer formed 0 candidates from
the 46/49 recorded injection points on WebGoat/DVWA, so
behind-the-wall COVERAGE (form-based authenticated surfaces) is the
next named gap; and the battery wiring (passing the labs' legal
identities through WEBPENT_AUTHORIZED_IDENTITY_FILE in the umdr49
workflow) is the operator's deployment decision.
"""


def main() -> None:
    text = REGISTER.read_text(encoding="utf-8")
    if HEADING in text:
        raise SystemExit("refusing: the UM-DR-69 opening entry is already present")
    if not text.endswith("\n"):
        text += "\n"
    REGISTER.write_text(text + ENTRY, encoding="utf-8")
    print("appended:", HEADING)
    print("lines added:", ENTRY.count("\n"))


if __name__ == "__main__":
    main()
