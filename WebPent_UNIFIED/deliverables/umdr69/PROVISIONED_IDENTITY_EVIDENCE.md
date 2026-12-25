# UM-DR-69 — the operator-provisioned legal identity (behind the wall)

**Window:** UM-DR-69 · opened 2026-12-25 · engine at head `d0b2e58`
(the umdr68 close).

## 1. The gap as measured before the window

The umdr68-era real-ground batteries (job logs read first-hand on
2026-12-25) measured the blind campaign on both no-registration labs:

```
[real] webgoat/run1: findings=0 confirmed=0 elapsed=4.598s
[real] supply (UM-DR-55): candidates=0 with_injection_points=0 injection_points=46
[real] identity_acquisition (UM-DR-57): status=BLOCKED cause=registration_endpoint_not_discovered
RESEARCH CAMPAIGN SKIPPED (operator-visible, R7): no hypotheses in the declared channel
[real] dvwa/run1: findings=0 confirmed=0 elapsed=4.729s
[real] supply (UM-DR-55): candidates=0 with_injection_points=0 injection_points=49
[real] identity_acquisition (UM-DR-57): status=BLOCKED cause=registration_endpoint_not_discovered
```

The engine's identity acquisition (UM-DR-57) is REGISTRATION-ONLY: one
synthetic test account created through the application's own public
registration function. An application with no public self-registration
— WebGoat and DVWA, whose legal logins the battery itself provisions
through the labs' own features — leaves the acquisition BLOCKED and the
campaign never tests behind the authentication wall: the legal identity
the operator authorized sits unused while the engine measures the
public 401s.

## 2. The lawful closure (three declared thaws, same-commit re-pinned)

The operator-provisioned legal identity, logged in through the
application's OWN login function:

- `src/webpent/shared/identity_acquisition.py` —
  `acquire_provisioned_identity(...)`: login-only, beside the synthetic
  path. The crawl's recorded surface is read through the SAME generic
  semantic vocabulary (zero-knowledge intact: no application-specific
  path, field name, token key or header scheme is encoded); the
  application's own login function is the only function that ever
  receives the credentials; the session is measured on a protected
  probe exactly like the synthetic path (`STATUS_ACQUIRED`, cause
  `provisioned_legal_login`; the record's `channel` names the path that
  produced it; schema `umdr69-identity-acquisition/1.1.0`).
- `src/webpent/shared/identity_provisioning.py` — the node's
  precedence: the provisioned identity FIRST (it is the engagement's
  authorized identity), the synthetic path the UNCHANGED fallback, and
  a failed provisioned attempt is carried in the returned record's
  `provisioned_attempt` (paths, status codes and the named cause only)
  — never silently dropped. The session is sealed into the worker vault
  exactly like the synthetic path, under the report-safe label
  `authorized-identity` (never the operator's username).
- `src/webpent/config/settings.py` — the ONE field
  `authorized_identity_file` (env `WEBPENT_AUTHORIZED_IDENTITY_FILE`):
  the operator's engagement-scoped JSON file with the legal identity.
  Default empty = the channel is OFF: a blind campaign stays blind.

## 3. The laws that do NOT change

- **Secrets law (the 57 law):** the operator's credentials live only
  for the login request. They are never logged, never written to the
  graph state, never sealed in a record — the evidence record carries
  field NAMES, discovered paths, status codes and counts only, and the
  vault binding carries the report-safe label.
- **Zero-knowledge law:** no application-specific path, field name,
  token key or header scheme is encoded anywhere; the lab's own
  credentials arrive from the OPERATOR's file, not from engine code
  (the zero-knowledge gate stays clean).
- **Honesty law:** every failure names its cause —
  `provisioned_login_failed:<outcome>`, `login_endpoint_not_discovered`,
  `provisioned_identity_incomplete`, `scope_not_declared`,
  `session_not_accepted_by_application` — never a guessed session.
- **The synthetic path is the unchanged fallback:** an application WITH
  public registration keeps its exact pre-window behavior when the
  channel is off, and the fallback runs only with the failed
  provisioned attempt recorded beside it.

## 4. Measured (scripts/umdr69_matrix.py, the identity seam)

| shape | status | cause | session |
| --- | --- | --- | --- |
| wall_before_channel_off | BLOCKED | registration_endpoint_not_discovered | no |
| wall_after_channel_on | ACQUIRED | provisioned_legal_login | yes |
| fallback_before_channel_off | CREATED | None | yes |
| fallback_after_wrong_provisioned | CREATED | None | yes |
| no_login_in_crawl | BLOCKED | login_endpoint_not_discovered | no |
| undeclared_scope | BLOCKED | scope_not_declared | no |

The wall shape: BLOCKED → ACQUIRED, the session reached the protected
probe, and NO registration request was ever made. The fallback shape:
CREATED → CREATED (unchanged), with the failed attempt recorded.
Honest refusals unchanged. Matrix:
`EVIDENCE/provisioned_identity_matrix.{json,md}`.

## 5. Tests (tests/test_umdr69_provisioned_identity.py, 12 tests)

the login-only acquisition reaches behind the wall (bearer + cookie
transports); the no-registration app without the channel stays BLOCKED
at the battery's measured cause (the pinned pre-window behavior); a
refused login, a missing login function, an undeclared scope and an
incomplete file each BLOCK with the named cause (no request where none
may be made); the node uses the provisioned identity first (record +
sealed vault binding + no registration request); a failed provisioned
login falls back to the synthetic path WITH the attempt recorded; the
channel off leaves the node untouched; an incomplete file disables the
channel quietly; the settings field defaults off and reads its env
alias. Secrets law asserted everywhere (no username, no password, no
session artifact in any record).

## 6. Named residual (carried forward honestly)

The provisioned identity reaches the wall; the CAMPAIGN behind it
still depends on the hypothesis supply: on WebGoat/DVWA the api_issue
transformer formed 0 candidates from the 46/49 recorded injection
points (batteries 63/64), so behind-the-wall COVERAGE — not reach — is
the next named gap: the family transformers must form candidates from
a form-based (non-JSON-API) authenticated surface. The battery wiring
(passing the labs' legal identities through
`WEBPENT_AUTHORIZED_IDENTITY_FILE` in the umdr49 workflow) is the
operator's deployment decision, kept for the next window.
