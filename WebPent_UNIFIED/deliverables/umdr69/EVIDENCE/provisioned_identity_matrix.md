# UM-DR-69 — the provisioned legal identity, measured before/after

Engine at head `d0b2e58` · the identity seam (the tests' own contract app; no real application's path).

| shape | status | cause | session |
| --- | --- | --- | --- |
| wall_before_channel_off | BLOCKED | registration_endpoint_not_discovered | no |
| wall_after_channel_on | ACQUIRED | provisioned_legal_login | yes |
| fallback_before_channel_off | CREATED | None | yes |
| fallback_after_wrong_provisioned | CREATED | None | yes |
| no_login_in_crawl | BLOCKED | login_endpoint_not_discovered | no |
| undeclared_scope | BLOCKED | scope_not_declared | no |

- wall before/after: `('BLOCKED', 'registration_endpoint_not_discovered')` -> `('ACQUIRED', 'provisioned_legal_login')`, the session reached the protected probe: **True**; no registration request was made: **True**
- the synthetic fallback is unchanged: **True**; the failed provisioned attempt is recorded, never hidden: **True**
- no login in the crawl blocks unchanged: **True**; an undeclared scope blocks before any request: **True**

The gap as measured before the window: batteries 63/64 job logs (read first-hand 2026-12-25): webgoat/run1 and dvwa/run1 both identity_acquisition status=BLOCKED cause=registration_endpoint_not_discovered, RESEARCH CAMPAIGN SKIPPED: no_hypotheses, findings 0/0

the operator's credentials live only for the login request; the application's own login function is the only consumer; zero-knowledge intact (no application literal anywhere); the synthetic path is the unchanged fallback
