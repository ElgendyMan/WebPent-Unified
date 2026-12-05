# UM-DR-58 — Identity Resume Evidence (P1-3, WP-d)

Before this round the synthetic identity's ACQUIRED session rode
`session_headers`/`session_cookies` in campaign state — channels the
checkpointer REDACTS (`checkpoints._SECRET_CHANNELS`) — and
`_restore_runtime_secrets` restored only the OPERATOR's password,
cookies and identity profiles. A resume continued WITHOUT the acquired
session, silently: no marker, no reason, no re-login decision.

## The bound session (the vault side)

`seal_bound_session(key, engagement_id=, client_id=, origin=, headers=,
cookies=, identity_ref=)` (worker-memory only this round; the
shared-store persistence is a named later round — a restart reports
`session_unavailable: not_found` explicitly, the honest outcome):

- the artifact is sealed under the vault's existing envelope and TTL
  (`WEBPENT_REAUTH_VAULT_TTL_SECONDS`, the one TTL authority —
  `not_after` equals the envelope expiry);
- the record carries its BINDING: engagement, client, origin
  (scheme://host:port of the acquisition target), identity ref,
  acquired_at, not_after;
- `lookup_bound_session(key, engagement_id=, origin=)` returns a NAMED
  outcome — `session_available` (the headers and cookies) or
  `session_unavailable` with a reason in {not_found, expired,
  engagement_mismatch, origin_mismatch, corrupt}. The binding is checked
  BEFORE any artifact is released; an expired envelope is removed and
  named (the lookup itself never sweeps first — the operator unseals
  do, which is why the resume consults the bound session BEFORE them);
- `clear_reauth_secret` revokes the bound session with every other
  record; `sweep_expired` and `vault_stats` cover it.

The key shape `client:engagement:session` follows
`identity_vault_key`'s family (colon-normalized, legacy fallback), so
cleanup addressing stays one family.

## The acquisition side (the descriptor, never the artifact)

At acquisition time (`identity_provisioning`) the session is sealed
bound to (engagement, client, origin), and the acquisition RECORD — the
checkpoint-safe one — gains `session_vault_binding`: {vault_key,
engagement_id, client_id, origin, acquired_at, not_after, sealed}.
Metadata only: the artifact never enters the record (the 57 law — the
record carries paths, fields, statuses and counts). When the seal
cannot happen (a vault with no usable key material), the descriptor
records `sealed: false` — the resume will name it, never guess.

## The resume side (explicit, never silent)

`_restore_runtime_secrets` consults the binding FIRST — before the
operator unseals, so an expired record is named "expired" rather than
swept into "not_found", and so an available acquired session takes
precedence over the operator's launch-time cookies:

- available → `session_headers`/`session_cookies` are restored into the
  channels;
- unavailable → `identity_acquisition["session_status"] = {"status":
  "session_unavailable", "reason": …}` — the marker rides the existing
  acquisition channel (no new state channel, no `state.py` thaw);
- an acquisition record that claims CREATED with NO sealed binding
  (an unsealable vault, or a worker restart) is named
  `session_unavailable: not_found` — the silent no-session resume is
  impossible;
- NO automatic re-login: re-acquisition stays the declared acquisition
  node's decision (the resume reports; it does not act).

## The measured proof (`tests/test_umdr58_identity_resume.py`, 13 tests)

The six named tests: (1) bound-at-acquisition (the descriptor AND the
sealed record; the artifact never in the record), (2) resume-restores,
(3) expired → `session_unavailable: expired`, (4) revoked →
`session_unavailable: not_found`, (5) cross-engagement →
`engagement_mismatch`, (6) a claimed session with no binding → named,
not silent — plus the origin-mismatch case, a BLOCKED acquisition
leaving no marker (nothing to claim), the key family, the
never-seal-empty rule, the sweep/stats coverage, the corrupt-envelope
removal and the no-key lookup. Related suites re-run green:
`test_umdr34_checkpoint_safety.py` + `test_checkpoint_redaction.py` +
`test_umdr57_identity_acquisition.py` (38 passed).
