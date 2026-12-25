# UM-DR-69 STATUS (2026-12-25)

## The window's state
- WP-1 `cf01276`: **CI 279 success**; battery 66 **success** —
  juiceshop 16/0 210.71s vs
  battery 65's 16/0:
  **zero result regressions** (57.650s faster);
  the channel is OFF in the battery (the unchanged default path).

## What the window delivered
The operator-provisioned legal identity: `acquire_provisioned_identity`
logs the operator's identity in through the application's OWN login
function (the same generic vocabulary; zero-knowledge intact), the node
tries it FIRST (the engagement's authorized identity), the synthetic
path stays the unchanged fallback with a failed attempt recorded in
`provisioned_attempt` (never hidden), the session is sealed into the
worker vault under the report-safe `authorized-identity` label, and the
ONE settings field `authorized_identity_file` keeps the channel OFF by
default. Three declared thaws re-pinned in the same commit; DR-009
regen 1344 -> 1345 (pin 31 unchanged); 12 new tests; the matrix:
BLOCKED -> ACQUIRED with the session reaching the protected probe and
NO registration request; the fallback shape unchanged.

## Evidence
PROVISIONED_IDENTITY_EVIDENCE.md,
EVIDENCE/provisioned_identity_matrix.{json,md}, CLOSE_EVIDENCE.json.
