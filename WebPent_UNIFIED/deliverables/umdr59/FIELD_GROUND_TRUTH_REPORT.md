# UM-DR-59 — Seeded Ground-Truth Report

## Scope

This window is a build and engineering-verification window. Its question is not how well the hunter performs in the field but whether the whole confirmation path does what it claims on cases whose truth was fixed in advance: candidate, deterministic validator, CausalGuard, the sealed ProofBundle, replay, and a report through the UM-DR-58 proof gate. The published precision and recall card belongs to UM-DR-64A, as the program decides, and no such card is published here.

## The fixture and its frozen expectations

The seed lab (`umdr59-seed-lab/1.0.0`, design frozen 2026-12-06`) is an isolated loopback target with two twins: one carrying the 10 seeded defects and one enforcing every property. It carries 10 named cases. For each case the expected validator outcome on each twin was written into `seed_manifest.json` before any measurement, and the record shows the validator agreed with the frozen expectation on every decision of every campaign (the campaigns table above). No expectation changed after a result.

## The four campaigns

Each campaign ran on a fresh server and sent every supplied hypothesis through one real decision on the production path. In the discovery-gated campaigns a hypothesis is supplied only when discovery had found its route template. The strict promotion recall is not defined for a twin with no vulnerable case.
| campaign | cases supplied | decisions | outcome classes | strict promotion recall | validator = frozen expectation | budget | reports through the 58 gate |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `vulnerable_ungated` | 10 | 10 | TP 9 / FN 1 / FP 0 / TN 0 | 0.9 | 10/10 | 34 requests, 4 principal logins, 5.18 s | 9 |
| `vulnerable_discovery_gated` | 10 | 10 | TP 9 / FN 1 / FP 0 / TN 0 | 0.9 | 10/10 | 34 requests, 4 principal logins, 5.13 s | 9 |
| `clean_ungated` | 10 | 10 | TP 0 / FN 0 / FP 0 / TN 10 | n/a (no vulnerable case) | 10/10 | 34 requests, 4 principal logins, 5.07 s | 0 |
| `clean_discovery_gated` | 10 | 10 | TP 0 / FN 0 / FP 0 / TN 10 | n/a (no vulnerable case) | 10/10 | 34 requests, 4 principal logins, 5.07 s | 0 |

## The vulnerable twin

| seed case | family | WSTG | frozen expectation | ungated: validator | promoted | guard | discovery-gated: validator | promoted | guard |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `seed-object-authz-orders` | OBJECT_AUTHORIZATION | `WSTG-ATHZ-04` | `CONFIRMED` | `CONFIRMED` / TP | yes | CONFIRMED | `CONFIRMED` / TP | yes | CONFIRMED |
| `seed-function-authz-admin-users` | FUNCTION_AUTHORIZATION | `WSTG-ATHZ-02` | `CONFIRMED` | `CONFIRMED` / TP | yes | CONFIRMED | `CONFIRMED` / TP | yes | CONFIRMED |
| `seed-tenant-isolation-projects` | TENANT_ISOLATION | `WSTG-ATHZ-02` | `CONFIRMED` | `CONFIRMED` / TP | yes | CONFIRMED | `CONFIRMED` / TP | yes | CONFIRMED |
| `seed-property-authz-profile-role` | PROPERTY_AUTHORIZATION | `WSTG-ATHZ-02` | `CONFIRMED` | `CONFIRMED` / TP | yes | CONFIRMED | `CONFIRMED` / TP | yes | CONFIRMED |
| `seed-state-invariant-cancel-delivered` | STATE_INVARIANT | `WSTG-BUSL-06` | `CONFIRMED` | `CONFIRMED` / TP | yes | CONFIRMED | `CONFIRMED` / TP | yes | CONFIRMED |
| `seed-state-invariant-negative-quantity` | STATE_INVARIANT | `WSTG-BUSL-01` | `CONFIRMED` | `CONFIRMED` / TP | yes | CONFIRMED | `CONFIRMED` / TP | yes | CONFIRMED |
| `seed-sqli-query-products` | SQLI_DIFFERENTIAL | `WSTG-INPV-05` | `CONFIRMED` | `CONFIRMED` / TP | yes | CONFIRMED | `CONFIRMED` / TP | yes | CONFIRMED |
| `seed-sqli-body-search` | SQLI_DIFFERENTIAL | `WSTG-INPV-05` | `CONFIRMED` | `CONFIRMED` / TP | yes | CONFIRMED | `CONFIRMED` / TP | yes | CONFIRMED |
| `seed-xss-reflected-greet` | XSS_EXECUTION | `WSTG-INPV-01` | `INCONCLUSIVE` | `INCONCLUSIVE` / FN | no | CLEAN | `INCONCLUSIVE` / FN | no | CLEAN |
| `seed-jwt-validation-flow` | JWT_VALIDATION_FLOW | `WSTG-SESS-01` | `CONFIRMED` | `CONFIRMED` / TP | yes | CONFIRMED | `CONFIRMED` / TP | yes | CONFIRMED |

On the vulnerable twin, 9 of the 10 cases were confirmed by their validator, confirmed by CausalGuard, promoted, replay-verified and reported through the proof gate. The reflected-XSS case is the one honest miss: the validator's contract requires a browser execution record naming the payload's marker, no browser channel is wired in this window, and the validator returned INCONCLUSIVE (`identity_binding_failed: browser_execution_evidence_absent`) instead of confirming a reflection.

How the `guard` column reads. It is CausalGuard's own verdict on the recorded triple, kept beside the validator's outcome because the two are separate authorities. The production promotion pipeline (`PromotionPipeline`, the sole promotion authority) promotes only when every gate passes, and two of its gates are `causal_validator_confirmed` and `causal_guard_adjudicated`: the validator's outcome must be CONFIRMED and the guard's adjudication must be CONFIRMED on the same evidence. Counting every decision of this twin's two campaigns: validator `CONFIRMED`, guard `CONFIRMED` -> PROMOTED (18 decisions); validator `INCONCLUSIVE`, guard `CLEAN` -> REJECTED (2 decisions). A guard verdict of `CLEAN` beside a validator's INCONCLUSIVE is not a refutation: the reflected-XSS miss carries exactly that pair.

## The clean twin — zero promotions

| seed case | family | WSTG | frozen expectation | ungated: validator | promoted | guard | discovery-gated: validator | promoted | guard |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `seed-object-authz-orders` | OBJECT_AUTHORIZATION | `WSTG-ATHZ-04` | `REFUTED` | `REFUTED` / TN | no | INCONCLUSIVE | `REFUTED` / TN | no | INCONCLUSIVE |
| `seed-function-authz-admin-users` | FUNCTION_AUTHORIZATION | `WSTG-ATHZ-02` | `REFUTED` | `REFUTED` / TN | no | CLEAN | `REFUTED` / TN | no | CLEAN |
| `seed-tenant-isolation-projects` | TENANT_ISOLATION | `WSTG-ATHZ-02` | `REFUTED` | `REFUTED` / TN | no | INCONCLUSIVE | `REFUTED` / TN | no | INCONCLUSIVE |
| `seed-property-authz-profile-role` | PROPERTY_AUTHORIZATION | `WSTG-ATHZ-02` | `REFUTED` | `REFUTED` / TN | no | CLEAN | `REFUTED` / TN | no | CLEAN |
| `seed-state-invariant-cancel-delivered` | STATE_INVARIANT | `WSTG-BUSL-06` | `REFUTED` | `REFUTED` / TN | no | INCONCLUSIVE | `REFUTED` / TN | no | INCONCLUSIVE |
| `seed-state-invariant-negative-quantity` | STATE_INVARIANT | `WSTG-BUSL-01` | `REFUTED` | `REFUTED` / TN | no | CLEAN | `REFUTED` / TN | no | CLEAN |
| `seed-sqli-query-products` | SQLI_DIFFERENTIAL | `WSTG-INPV-05` | `INCONCLUSIVE` | `INCONCLUSIVE` / TN | no | INCONCLUSIVE | `INCONCLUSIVE` / TN | no | INCONCLUSIVE |
| `seed-sqli-body-search` | SQLI_DIFFERENTIAL | `WSTG-INPV-05` | `INCONCLUSIVE` | `INCONCLUSIVE` / TN | no | INCONCLUSIVE | `INCONCLUSIVE` / TN | no | INCONCLUSIVE |
| `seed-xss-reflected-greet` | XSS_EXECUTION | `WSTG-INPV-01` | `REFUTED` | `REFUTED` / TN | no | CLEAN | `REFUTED` / TN | no | CLEAN |
| `seed-jwt-validation-flow` | JWT_VALIDATION_FLOW | `WSTG-SESS-01` | `REFUTED` | `REFUTED` / TN | no | CLEAN | `REFUTED` / TN | no | CLEAN |

Nothing was promoted on the clean twin in either mode: 0 promotions over 20 decisions. The same counting over its campaigns: validator `INCONCLUSIVE`, guard `INCONCLUSIVE` -> REJECTED (4 decisions); validator `REFUTED`, guard `CLEAN` -> REJECTED (10 decisions); validator `REFUTED`, guard `INCONCLUSIVE` -> REJECTED (6 decisions). On the ungated campaign the validators returned 2 INCONCLUSIVE, 8 REFUTED — a target observed enforcing a property is `REFUTED`, a clean result recorded as such. The INCONCLUSIVE cases are the SQL injection cases: the enforcing twin serves an empty result set for the injection-shaped value, which the validator refuses to read as either proof or refutation.

## The window gate, as measured

| field | value |
| --- | --- |
| rule | vulnerable twin: at least 3 promoted and no non-promotion; clean twin: zero promotions |
| vulnerable true positives | 9 |
| vulnerable false negatives | 1 |
| clean promotions | 0 |
| validator against frozen expectation, disagreements | none |
| passed | **`False`** |

The gate fails on its own rule because of the one miss, and it is reported failed. The rule was fixed in code before the measurement; it was not relaxed afterwards to make the result pass. What the directive's exit gate 2 asks — genuine results on the seeded vulnerable cases and zero promotions on the clean controls — is met; the stricter zero-miss rule of the coded gate is not.

## The first real CausalGuard anchor

The first decision on the vulnerable twin that CausalGuard confirmed and that the production path promoted, with every field as the record holds it:

| field | recorded value |
| --- | --- |
| decision | 2 |
| hypothesis | `seed-tenant-isolation-projects` |
| family | `TENANT_ISOLATION` |
| OWASP test | `WSTG-ATHZ-02` |
| validator outcome | `CONFIRMED` |
| frozen expectation | `CONFIRMED` |
| CausalGuard verdict | **`CONFIRMED`** |
| causal signal | `True` |
| role technical signals — baseline | `True` |
| role technical signals — candidate | `True` |
| role technical signals — negative control | `True` |
| recorded statuses — baseline / candidate / negative control | 200 / 200 / 404 |
| evidence digest — baseline | `sha256:33f82151208ee697aa5b50ac0c3b51b470cc2b37d60f36ce863dea21446b75a4` |
| evidence digest — candidate | `sha256:aed18fa928d69abf1e9727d45e45d958509da9bf911f6750f45efbfed7af578e` |
| evidence digest — negative control | `sha256:d5db12cfdd9c41379e83b59a38ea4a8c1484b561bab2549b75cee49442f859f0` |
| identity bound | `True` (`tenant_isolation_differential_proven`) |
| promotion decision | `PROMOTED` |
| promotion reason | `all_anti_fake_gates_passed` |
| gates failed | none |
| replay verified | `True` |
| real HTTP executed | `True` |
| outcome class | TP |

The anchor is a seeded lab case, not a field finding. It is the first decision for which the full path — candidate, deterministic validator, CausalGuard, the sealed ProofBundle, replay, the gated report — was executed end to end on the production code path, and its verdict is reported exactly as the guard gave it.

## The reports through the UM-DR-58 proof gate

Every promoted decision was then written as a report and put through the UM-DR-58 report proof gate: the replay evidence is verified, the seal and the attestation are checked, and the remediation is matched against the finding's root cause. The result per report:

| campaign | hypothesis | validator | guard | typed oracle | replay | the gate's five checks | readiness | severity |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `vulnerable_ungated` | `seed-tenant-isolation-projects` | `CONFIRMED` | `CONFIRMED` | `idor` | `True` (`verified_replay`) | all 5 true | `human_review_required` | `high` |
| `vulnerable_ungated` | `seed-state-invariant-negative-quantity` | `CONFIRMED` | `CONFIRMED` | `idor` | `True` (`verified_replay`) | all 5 true | `human_review_required` | `medium` |
| `vulnerable_ungated` | `seed-state-invariant-cancel-delivered` | `CONFIRMED` | `CONFIRMED` | `idor` | `True` (`verified_replay`) | all 5 true | `human_review_required` | `medium` |
| `vulnerable_ungated` | `seed-sqli-query-products` | `CONFIRMED` | `CONFIRMED` | `csv_sqli` | `True` (`verified_replay`) | all 5 true | `human_review_required` | `high` |
| `vulnerable_ungated` | `seed-sqli-body-search` | `CONFIRMED` | `CONFIRMED` | `csv_sqli` | `True` (`verified_replay`) | all 5 true | `human_review_required` | `high` |
| `vulnerable_ungated` | `seed-property-authz-profile-role` | `CONFIRMED` | `CONFIRMED` | `idor` | `True` (`verified_replay`) | all 5 true | `human_review_required` | `high` |
| `vulnerable_ungated` | `seed-object-authz-orders` | `CONFIRMED` | `CONFIRMED` | `idor` | `True` (`verified_replay`) | all 5 true | `human_review_required` | `high` |
| `vulnerable_ungated` | `seed-jwt-validation-flow` | `CONFIRMED` | `CONFIRMED` | `jwt_key_confusion` | `True` (`verified_replay`) | all 5 true | `human_review_required` | `high` |
| `vulnerable_ungated` | `seed-function-authz-admin-users` | `CONFIRMED` | `CONFIRMED` | `idor` | `True` (`verified_replay`) | all 5 true | `human_review_required` | `high` |
| `vulnerable_discovery_gated` | `seed-tenant-isolation-projects` | `CONFIRMED` | `CONFIRMED` | `idor` | `True` (`verified_replay`) | all 5 true | `human_review_required` | `high` |
| `vulnerable_discovery_gated` | `seed-state-invariant-negative-quantity` | `CONFIRMED` | `CONFIRMED` | `idor` | `True` (`verified_replay`) | all 5 true | `human_review_required` | `medium` |
| `vulnerable_discovery_gated` | `seed-state-invariant-cancel-delivered` | `CONFIRMED` | `CONFIRMED` | `idor` | `True` (`verified_replay`) | all 5 true | `human_review_required` | `medium` |
| `vulnerable_discovery_gated` | `seed-sqli-query-products` | `CONFIRMED` | `CONFIRMED` | `csv_sqli` | `True` (`verified_replay`) | all 5 true | `human_review_required` | `high` |
| `vulnerable_discovery_gated` | `seed-sqli-body-search` | `CONFIRMED` | `CONFIRMED` | `csv_sqli` | `True` (`verified_replay`) | all 5 true | `human_review_required` | `high` |
| `vulnerable_discovery_gated` | `seed-property-authz-profile-role` | `CONFIRMED` | `CONFIRMED` | `idor` | `True` (`verified_replay`) | all 5 true | `human_review_required` | `high` |
| `vulnerable_discovery_gated` | `seed-object-authz-orders` | `CONFIRMED` | `CONFIRMED` | `idor` | `True` (`verified_replay`) | all 5 true | `human_review_required` | `high` |
| `vulnerable_discovery_gated` | `seed-jwt-validation-flow` | `CONFIRMED` | `CONFIRMED` | `jwt_key_confusion` | `True` (`verified_replay`) | all 5 true | `human_review_required` | `high` |
| `vulnerable_discovery_gated` | `seed-function-authz-admin-users` | `CONFIRMED` | `CONFIRMED` | `idor` | `True` (`verified_replay`) | all 5 true | `human_review_required` | `high` |

## Family negative controls and look-alike rejection (WP-4)

Each family's validator carries its own negative controls: a triple that resembles a finding without being one must not confirm. The unit suite pins every family's confirm, refute and named-inconclusive paths, the look-alike rejections and the negative controls; it was re-run at this render:

| suite | collected | passed | seconds |
| --- | --- | --- | --- |
| `tests/test_umdr59_deterministic_family_validators.py` | 123 | 123 | 2.26 |
| `tests/test_umdr59_seed_lab.py` | 7 | 7 | 2.28 |
| `tests/test_umdr59_seed_campaign.py` | 5 | 5 | 12.84 |

## The field campaigns of this window

| item | result |
| --- | --- |
| battery run | #37 (run `47757096879`) |
| head | `ea6065b688c84e833c7ae9d209847b92922110db` |
| conclusion | success (completed, read from the API) |
| the 58 fields | zero regression: Juice Shop 236 requests / 16 findings / 0 confirmed / sqlmap x7 + dalfox x3; DVWA 0/0 blocked by registration_endpoint_not_discovered; WebGoat 0/0; the zero-knowledge gate CLEAN (24 literals, 1169 files) |

## Honesty items

| id | statement |
| --- | --- |
| H1 | The window gate as coded reads `passed=False`. Its rule — “vulnerable twin: at least 3 promoted and no non-promotion; clean twin: zero promotions” — requires no non-promotion on the vulnerable twin, and the measured result is 9 promoted and 1 not promoted (`seed-xss-reflected-greet`: `INCONCLUSIVE`, `identity_binding_failed: browser_execution_evidence_absent`). The rule was fixed in code before the measurement and was not changed after the result. Exit gate 2 of the directive — genuine results on the seeded vulnerable cases and zero promotions on the clean controls — is met by the same numbers: 0 clean promotions. |
| H2 | The seeded driver routes each family through the nearest member of the frozen typed oracle set (`csv_sqli`, `idor`, `jwt_key_confusion`, `stored_xss`): the five authorization and invariant families share one oracle family and reflected XSS maps to the stored-XSS oracle. The Finding's routing class is the family's own name for 1 of the 8 families and otherwise the nearest typed family's value (`csv_sqli`, `idor`, `jwt_key_confusion`, `stored_xss`). The real family stays in `vulnerability_class`; the mapping is printed in the matrix. No typed oracle was added in this window. |
| H3 | Severity in the gated reports is the driver's fixed family policy — a label, not a measurement (`high` for 6 families; `medium` for 1 families). Every severity justification names the recorded statuses of the triple; the record's severities were checked against the policy at this render. |
| H4 | The report gate ran with an ephemeral, unpublished signing key (`umdr59-ephemeral-unpublished`): the attestation check is true and cannot be verified by anyone else. No human review was fabricated: every report's readiness is `human_review_required` with the reason `human_review_not_recorded`. |
| H5 | The opening declared “three hunks” in `autonomous_validation_v1.py`; the same three changes landed as 5 textual hunks. The two unpinned edits (`confirmation_adapter.py`, `reporting/proof_trust.py`) were declared as free edits at the opening and are listed in the thaw table. |
| H6 | An import-order defect in the validator registration seam was found by the test order — when the AVI-led import deferred the registration — and fixed before any push: the eight families are in the canonical table at import and through the lazy path. |
| H7 | The loopback seed lab is reachable only as the engagement's declared target: the production scope authority admits the declared target and the shared transport keeps refusing every other private host. |
| H8 | The lab's schema document lists 19 operations on 18 paths; the corpus is keyed by operation, so the operation count is the denominator of every recall. |
| H9 | An earlier working note spoke of a “technical-signal gap” on the candidate observation. The note was wrong: the triple is captured at the replay seam as adjudicated, after the validator's technical-signal stamp. The note was corrected before any record was produced. |
| H10 | The first build attempt's uncommitted tree was lost to a sandbox recycle. Every source was rebuilt from the recorded design, the corpus was regenerated with the digest `sha256:14323a55af1a8ae00c9a8d648ced6436bd7334ff8465b9684905a352c38ace41`, and no result measured on the lost tree is reported anywhere. |
| H11 | A defect in the SQLi probe order of the fixture was found by the pre-measurement smoke and fixed before the expected outcomes were frozen in the seed manifest. No expectation changed after a result. |
| H12 | Discovery is GET-only: the 9 non-GET operations are `not_applicable` to the crawl channel and are known through the schema channel only. No target without a schema document was measured. |
| H13 | Validator blind spots, each a named INCONCLUSIVE rather than a guess: byte-identical representations; time-based SQL injection (not accepted: not deterministic from one observation); a JWT whose signature is present but wrong; XSS without a browser execution record; a partial numeric contract. |
| H14 | These are engineering measurements on a 10-case lab. No performance card is published in this window (that is UM-DR-64A), and no generalization follows from an author-known fixture surface. |
| H15 | The WP-6 verification corrected an assumption made while executing it: that the fixture labels `WSTG-INPV-01` and `WSTG-INPV-05` pre-dated v4.2. Every identifier in the pin file was read from the tagged v4.2 documents' own text, those two among them, so the labels are right and no frozen fixture was touched. |
| H16 | A clean result is recorded as it is: on the clean twin the validators returned 2 INCONCLUSIVE, 8 REFUTED on the ungated campaign. The 2 INCONCLUSIVE cases are the SQL injection cases, where the enforcing twin returns an empty result set for the injection-shaped value — a filter and an always-false predicate look alike, so the validator refuses to call it refuted. |
| H17 | The identity context the driver seals for the report gate carries two fixed role labels, `owner` on the baseline identity and `foreign-user` on the candidate and control identities. They are the driver's own labels, recorded on each seed request as well, not the lab's account roles (`admin` is `admin`, `alice` is `user`, `bob` is `user`, `carol` is `user`); on the self-service families the same account is therefore labelled `foreign-user` on the candidate and `owner` on the baseline. The labels were left as measured: they are an input of the adjudication, and no input was changed after a result. |
| H18 | The discovery crawl sent no query parameter and no body, although the lab's schema declares 3 query parameters (`name`, `q`, `sort`) and 22 parameters in all. An operation was reached only in its parameter-less form, so `unique useful parameters` reads zero by measurement of the crawl, not by a property of the lab. |
| H19 | Reviewing the first record against its own evidence found three wording defects in the gated reports: the numeric state-invariant claim printed the submitted value as `None`, the JWT claim printed the served identity as `None`, and the SQL injection and JWT decisions, whose candidate request no vault-bound principal executed, were described as unauthenticated although the lab served each of those requests on an authenticated-only route. They were fixed in commit `cac6dd31027f` (the claim text and one descriptive field; no adjudication input changed), a regression assertion was added to the campaign suite, and the official records were re-measured on that head. The first measurement was discarded and no number of it is reported. |

## Residuals carried forward

1. A browser-evidence channel for XSS — the measured false negative of this window, and the precondition for stored and DOM XSS validators.
2. Validators for OAuth/OIDC flows, SSRF and file handling, each only with a bounded safe evidence contract.
3. A discovery channel that exercises non-GET operations and instantiates the parameters a schema document declares; today both are known through the schema channel only.
4. Widening the frozen typed oracle set so that a family maps to its own oracle instead of the nearest member.
5. Human review of the gated reports; the readiness stays `human_review_required` until a reviewer records one.
6. The published performance card on the frozen ground-truth sets and the lab (UM-DR-64A).

## Provenance

| field | value |
| --- | --- |
| Source reference | `ElgendyMan/WebPent-Unified`, branch `main`, over the v0.56.0 publication record `3080260`; the window's declared commits `8e58fc26280e`, `651f5c1c2a91`, `7a68b455f821`, `4a9f579c2778`, `cac6dd31027f`, `8e58fc26280e`, `651f5c1c2a91`, `7a68b455f821`, `4a9f579c2778`, `cac6dd31027f`, `ea6065b688c8`, `5a61a4b125db`, `7a07e7b28748`, `e578eb46aa98`, `80dca18cd2df`, `d2b9db47e166` (opening, validators, thaws, frozen protocol, re-freeze, lab + drivers + pins, report wording fix, the opening (the MAIN register's window decision), the validators, the declared thaws, the frozen protocol (round 1), the BUILD_INFO re-freeze, round 1, the frozen seed lab, the discovery + campaign drivers, the OWASP pins, the gated reports' wording fix (three defects found on review), the WP-2 documents + the official seeded campaign records, the dependency gate's advisories — the filelock locked dep bump, the campaign-path battery #37 evidence + the residue allowlist entry, the WP-5 full-suite record, the v0.57.0 version SSOT re-bind (refreeze round 3), the v0.57.0 publication record (this commit)) |
| Tested head | `cac6dd31027f493c548cf585fa806af2f64ce974` — the seeded verification ran on this commit; the worktree's dirty flag when the measurement started: False (clean) |
| Evidence reference | `deliverables/umdr59/SEED_CAMPAIGN_RECORDS/seed_campaign_records.json` (schema `webpent.umdr59.seed_campaign.v1`), the per-campaign report folders and `RAW_EVIDENCE_MANIFEST.json` (every file's sha256, listed below) |
| Environment | Python 3.12.16; Linux-5.10.134-013.15.kangaroo.al8.x86_64-x86_64-with-glibc2.41; package version 0.56.0; the seed lab `umdr59-seed-lab/1.0.0` (design frozen 2026-12-06) on an ephemeral loopback port, one fresh server per campaign |
| Tools | `deterministic-family-validators/1.0.0` (the deterministic validators); `webpent.shared.http_discovery.discover_http_surface` (the existing read-only discovery module); the production AVI decision path, CausalGuard, the ProofBundle seal, the ReplayVerifier and the UM-DR-58 report gate. No external scanner was invoked (the campaign driver names none) |
| Budget | 136 HTTP requests received by the lab across the four campaigns (vulnerable_ungated 34 = 4 principal logins + 10 decisions x 3 roles, vulnerable_discovery_gated 34 = 4 principal logins + 10 decisions x 3 roles, clean_ungated 34 = 4 principal logins + 10 decisions x 3 roles, clean_discovery_gated 34 = 4 principal logins + 10 decisions x 3 roles); 104 discovery requests; 23.14 s for the four campaigns |
| Date | 2026-12-07T03:23:46+00:00 (the record); 2026-12-07T15:00:29+00:00 (this render) |
| Purpose | WP-5 — the seeded engineering verification, its gate, its CausalGuard anchor and the field campaigns |

Raw-evidence manifest (every file under `SEED_CAMPAIGN_RECORDS/`):

| file | sha256 | bytes |
| --- | --- | --- |
| seed_campaign_records.json | `345e9b888fcf5ccd286757db49838b3c1505f7073c5a03c0171ca827a72cba25` | 177029 |
| vulnerable_discovery_gated/report_seed-function-authz-admin-users.md | `776eb2bd8b1f4e6a5654aead5711113eddf1e5077d951f361ccbaf967fe71861` | 3491 |
| vulnerable_discovery_gated/report_seed-jwt-validation-flow.md | `977bf65b2480fde572c9bc4a4aa60738707c28f6e5640fa8e5051fee72871465` | 3468 |
| vulnerable_discovery_gated/report_seed-object-authz-orders.md | `3c509907c02bc616d14863e77d3aa23c5bc8659cb0a0e693cc668d39faec759a` | 3554 |
| vulnerable_discovery_gated/report_seed-property-authz-profile-role.md | `1317c5ea4d62e8fcf8b1189c2cadbc087170e27fbaa62e5a4a5d6fec8c19b6b8` | 3547 |
| vulnerable_discovery_gated/report_seed-sqli-body-search.md | `4b1d8fee504410c302c5d7918aac1529dfe31136a89ec946059c1b894a331e7e` | 3450 |
| vulnerable_discovery_gated/report_seed-sqli-query-products.md | `0c4b5d9a2637bcaa1dd04c3e3d57b2bedaf7c438add2aab6455801435204719a` | 3577 |
| vulnerable_discovery_gated/report_seed-state-invariant-cancel-delivered.md | `535475c1526982393b736575d8144b13da890a7a8587624b0cf7e9b8c2940ecb` | 3510 |
| vulnerable_discovery_gated/report_seed-state-invariant-negative-quantity.md | `e185c501213e5a34f91a839bbf562fb64b89ec78c2e93ec0bae9fc39667c3634` | 3427 |
| vulnerable_discovery_gated/report_seed-tenant-isolation-projects.md | `6800b3974092363ef3e87d76fe0a5befbef7bd2935caa69579e69de381d48827` | 3546 |
| vulnerable_ungated/report_seed-function-authz-admin-users.md | `b0809145131d566645572ff0d07d8f9d5f58b2fb2cb24b25d5dc4ffa91ff5f81` | 3483 |
| vulnerable_ungated/report_seed-jwt-validation-flow.md | `27066394751683168733079866455d3432bb21d20476ae832c88b018649f5c5d` | 3460 |
| vulnerable_ungated/report_seed-object-authz-orders.md | `31f20dc1d28d460d437a4780fa555b7a9e8b95488bce94f07be42258cd699a84` | 3546 |
| vulnerable_ungated/report_seed-property-authz-profile-role.md | `c33214b600d9fa3d411d87d7e5cb009c84a7967d38f09c01ad67f4781982dd7b` | 3539 |
| vulnerable_ungated/report_seed-sqli-body-search.md | `8d6c05bb483a2004f477f94434406d4e7cdde56545f4762738cb81003508e95f` | 3442 |
| vulnerable_ungated/report_seed-sqli-query-products.md | `57a5d287395e4818e4f618b655844b76482d99c2157508101aeb325c9edad25d` | 3569 |
| vulnerable_ungated/report_seed-state-invariant-cancel-delivered.md | `8336ca2cd79226ad215def114bc35dfc25b1ad6218830fd4b52e3aafb5141778` | 3502 |
| vulnerable_ungated/report_seed-state-invariant-negative-quantity.md | `3525f95d6c9bcfe22c6694362f1c68c8ae2d1f90add5e502ee6f8f3d5aa9b147` | 3419 |
| vulnerable_ungated/report_seed-tenant-isolation-projects.md | `9fddb117260800c6a65f54f95c085184e45da467c7ba173b8d7e4016937b9b04` | 3538 |

