# UM-DR-59 — window DRIFT REGISTER (deterministic confirmation + discovery coverage)

Parent: the MAIN lineage register `WebPent_UNIFIED/DRIFT_REGISTER.md` (entry “UM-DR-59 — the deterministic-confirmation + discovery-coverage window”). The program's single state record is `deliverables/umdr58/PROGRAM_STATE.md`. Governing precedence on conflict: (1) `UMDR58_PROGRAM_ULTIMATE_COMPLETION.md`, (2) `WEBPENT_ULTIMATE_AUTONOMOUS_BUG_HUNTER_MASTER_PLAN.md`, (3) `UMDR59_PROMPT.md`.

Every number below is rendered from a machine record by `scripts/umdr59_render_documents.py`; this register is re-rendered, never hand-edited, at each evidence event of the window.

## D0 — opening (dated 2026-12-06 in the MAIN register's heading, committed at `2026-12-07T00:53:27Z`, before any code)

The opening entry was written in the MAIN register before any code (commit `8e58fc26280ed213c7d44827e180152d79099c75`, committed at `2026-12-07T00:53:27Z`; the window was dated by the register's heading) and is quoted here from that file rather than retyped:

> **Phase 0 — read from the GitHub API, not assumed (re-read at the opening
> commit on 2026-12-07; first read 2026-12-06):** `main` HEAD
> `308026023e75dd4a6b29ce0bcdd5c09bed9fbf51` (the v0.56.0 publication record); tag `v0.56.0` →
> `f4137cb458915b2b2587fb7fd95f2280c44f176a`; Release `470452441`; CI `47537033365` = completed/success on `f4137cb`; `47539854795` = completed/success on `3080260`;
> battery #34 = run `47490349056` (`umdr49-real-ground-battery`) `completed/success`
> on head `6611505`. Gaps found in `PROGRAM_STATE.md` and carried into this
> window's close (to reconcile, not to re-argue): its battery table has no #34
> row and its suite table has no UM-DR-58 full-suite row (`b38171f`,
> 10459 = 10459 executed, `accounting_consistent=1`).
>
> **Baseline room before the first line (L18):** `df -h /` at the opening →
> 9.9G size, 8.1G used, 1.3G available (88%). Local gates on the untouched head `3080260`
> (`scripts/umdr58_local_gates.sh`): 836 passed, honesty PASS, suite floor
> 10488 ≥ 8115, ruff 8125 = the frozen ratchet, dead-code 148 ≤ 149,
> `LOCAL_GATES_EXIT=0`.
>
> **Expected thaws — named before any code (each one = declared thaw + re-pin in
> the code commit that carries the change + DR-009 regen + declared re-freeze +
> `manifest_digest` re-bind, protocol 53):**
>
> - `src/webpent/production/validators.py` — the registration seam: the eight
>   deterministic family validators join `VALIDATORS` and the lazy fallback table
>   (a circular-import-guarded import at the end of the registry block; no
>   existing validator line changes).
> - `src/webpent/production/experiment_fabric.py` — eight new
>   `EXPERIMENT_REGISTRY` entries (the candidate → experiment supply for the new
>   families); no existing entry changes.
> - `src/webpent/production/autonomous_validation_v1.py` — three hunks: the new
>   principal-bound families join `_M4_PRINCIPAL_FAMILIES`; the executor records
>   the vault-bound principal, the submitted parameter, the pre-declared
>   invariant contract and the presented-token structure on the observation (so
>   the ReplayVerifier sees the same evidence); `_compute_identity_binding`
>   delegates the new families to their family identity proof.
> - At the release commit only: the version SSOT files of the round-5 precedent
>   (including the manifest-pinned `src/webpent/__init__.py`).
>
> **New pin (scope completion, never frozen before):**
> `src/webpent/production/deterministic_family_validators.py` — pure functions of
> the recorded triple; no I/O. Expected manifest size after the re-freeze:
> 666 → 667 entries (3 re-pins + 1 new pin).
>
> **Free (unpinned) edits:** `src/webpent/production/confirmation_adapter.py`
> (the three new authorization families join its differential and object-control
> sets), `src/webpent/reporting/proof_trust.py` (root-cause terms for the eight
> new report classes), `tests/test_frozen_module_gate.py` (the new pin's
> whitelist entry).
>
> **Announced deliverables under `deliverables/umdr59/`:**
> `DRIFT_REGISTER.md`, `DETECTION_FAMILY_CAPABILITY_MATRIX.md`,
> `SURFACE_DISCOVERY_COVERAGE.md`, `FIELD_GROUND_TRUTH_REPORT.md`,
> `SEED_CAMPAIGN_RECORDS/` (the seeded engineering verification, both twins) and
> `FIELD_CAMPAIGN_RECORDS/battery_run<N>/` (the campaign-path battery; N is read
> from the API at dispatch).
>
> **Target families (eight deterministic validators):** object authorization
> (IDOR/BOLA), function authorization (BFLA), tenant isolation, property
> authorization (mass assignment), business-logic state invariants, SQL injection
> (query + body), reflected XSS (browser-evidence contract), JWT validation
> flow. Stored/DOM XSS, OAuth/OIDC flows, SSRF and file handling are named
> `NOT_IMPLEMENTED` with their cause unless a bounded evidence contract exists.
>
> **Required seeded fixtures (new, versioned, never a change to an existing
> lab):** `benchmarks/umdr59_seed_lab/` — ten named seed cases, each with a
> vulnerable twin and an enforcement (clean) twin, plus a frozen versioned
> known-surface corpus for the discovery-recall measurement.
>
> **Regeneration disclosure (2026-12-07):** the first build attempt's uncommitted
> working tree was lost with a sandbox recycle. Every source was rebuilt from
> the recorded design under `scripts/umdr59_src/` and re-installed with a
> repeatable installer; the lab's design-freeze date stays `2026-12-06`. The
> known-surface corpus is regenerated and its digest compared with the pre-loss
> value before any measurement (the comparison is recorded in the window
> register); the seed manifest digest is pinned before any re-measurement. No
> result measured on the lost tree is reported anywhere in this window — every
> number is re-measured on the regenerated fixture.

## D1 — the declared thaws executed, and the frozen protocol

Each file below was named at the opening. The diff column is read from git between the v0.56.0 publication record and the window's final code commit (`cac6dd3`).

| file | declared as (MAIN register) | role at the re-freeze | window diff | manifest digest |
| --- | --- | --- | --- | --- |
| `src/webpent/production/validators.py` | thaw — the registration seam | re-pinned | +58 / -0 | `0b01db9bf0efe45d` |
| `src/webpent/production/experiment_fabric.py` | thaw — eight registry entries | re-pinned | +118 / -0 | `93bf9251b3d6b283` |
| `src/webpent/production/autonomous_validation_v1.py` | thaw — three changes | re-pinned | +52 / -2 | `570b67cce881b5f4` |
| `src/webpent/production/deterministic_family_validators.py` | new pin | re-pinned | +1079 / -0 | `f0e32034b0b2bb13` |
| `src/webpent/production/confirmation_adapter.py` | free (unpinned) edit | not pinned (the free edit as declared) | +4 / -0 | `not in the manif` |
| `src/webpent/reporting/proof_trust.py` | free (unpinned) edit | not pinned (the free edit as declared) | +16 / -0 | `not in the manif` |

The frozen protocol was executed as declared. The DR-009 direct-I/O inventory was regenerated (1319 -> 1319 records; 29 added and 29 removed unique identities, all pure line shifts of the thawed files; the unapproved pin 29 -> 29). The manifest was re-frozen and now lists 667 entries; the digest bound in `BUILD_INFO.json` (`17e0a6ea6fbf7f94…`) equals the digest computed from the manifest file at this render (`17e0a6ea6fbf7f94`). The re-freeze's BUILD_INFO re-bind is its own declared commit, as the build-info honesty gate requires.


## D2 — WP-1: surface discovery coverage, measured

The existing read-only discovery module ran twice against each twin of the seed lab. Discovery recall is 1.000 (19 of 19 operations): 10 operations `tested`, 9 `not_applicable` to the GET-only crawl and 0 `blocked`. The schema channel alone accounts for 1.000 and the crawl channel for 0.526. The crawl sent no parameter value although the lab's schema declares 22 parameters, so the parameters are known through the schema channel only (honesty item H18). The secondary metrics and the per-operation states are in `SURFACE_DISCOVERY_COVERAGE.md`. Discovery recall is reported apart from the vulnerability recall throughout.

## D3 — WP-2: the detection family capability matrix

`DETECTION_FAMILY_CAPABILITY_MATRIX.md` holds all thirteen columns the directive requires for 13 families: the eight deterministic families measured on the lab, and stored XSS, DOM XSS, OAuth/OIDC flows, SSRF and file handling stated `NOT_IMPLEMENTED` with their causes. No critical-path cell holds `IMPLEMENTED_NOT_INTEGRATED` (exit gate 3).

## D4 — WP-3 and WP-4: the deterministic validators and their negative controls

`src/webpent/production/deterministic_family_validators.py` (`deterministic-family-validators/1.0.0`) holds 8 validators that are pure functions of the recorded triple; 5 of the families sit inside the M4 principal-bound perimeter. A condition the observation cannot establish is one of 55 named INCONCLUSIVE signals, never an assumption, and a target observed enforcing a property is `REFUTED`. The unit suite pins every family's confirm, refute and inconclusive paths, the look-alike rejections and the negative controls; with the lab and campaign suites the window's own suites collect 135 tests.

## D5 — WP-5: the seeded engineering verification

On the vulnerable twin 9 of 10 seeded cases were confirmed, promoted and reported through the UM-DR-58 proof gate; on the clean twin there were 0 promotions over both modes. The first real CausalGuard anchor is the case `seed-tenant-isolation-projects`, with the verdict `CONFIRMED` as the guard gave it. The window gate as coded reads `passed=False` because its rule also requires no miss on the vulnerable twin and the reflected-XSS case is INCONCLUSIVE without a browser execution channel. The rule was not changed after the result. The full account, the anchor's every field and the gated reports are in `FIELD_GROUND_TRUTH_REPORT.md`.

## D6 — WP-6: the OWASP references pinned to the stable releases

`benchmarks/umdr59_seed_lab/owasp_pins.json` pins OWASP WSTG stable `4.2` (tag `v4.2`, commit `dd33419e10ed`, release 34767925) with 12 test identifiers, and ASVS stable `5.0.0` (tag `v5.0.0_release`, commit `5cf9b032440b`, release 221512721) with 24 requirement identifiers. Every identifier was read from the tagged documents' own text through the GitHub API, and every fixture label is one of them.

## D7 — WP-7: the tool language, reused and re-checked

The tool-language contract was already in force from earlier windows; this window adds no code for it. Each of its 8 statements was checked against the source at this render, and the two suites that pin it were re-run (see the matrix document). The seeded campaign invokes no scanner.

## D8 — the directive's exit gates

| # | exit gate | verdict | evidence |
| --- | --- | --- | --- |
| 1 | Discovery recall measured against a frozen, versioned corpus | MET | 19 of 19 corpus operations discovered (1.000): schema channel 1.000, crawl channel 0.526; reported apart from the vulnerability recall in `SURFACE_DISCOVERY_COVERAGE.md` |
| 2 | Genuine results on the seeded vulnerable cases and zero promotions on the clean controls | MET | 9 promoted on the vulnerable twin, each confirmed by CausalGuard and replay-verified; 0 promotions on the clean twin over both modes |
| 3 | The capability matrix without `IMPLEMENTED_NOT_INTEGRATED` in a critical path | MET | 0 occurrences across the 8 critical-path families and their thirteen columns; the generator stops otherwise |
| 4 | The battery on the campaign-path tree green, its number read from the API at dispatch, no regression on the 58 fields | MET | run #37 (`47757096879`) on `ea6065b688c84e833c7ae9d209847b92922110db`: success (completed, read from the API); the 58 fields: zero regression: Juice Shop 236 requests / 16 findings / 0 confirmed / sqlmap x7 + dalfox x3; DVWA 0/0 blocked by registration_endpoint_not_discovered; WebGoat 0/0; the zero-knowledge gate CLEAN (24 literals, 1169 files) |
| 5 | A full-suite record with `accounting_consistent=true` on the exact tested head | MET | head `ea6065b688c84e833c7ae9d209847b92922110db`: 10624 collected, 10615 passed, 0 failed, accounting_consistent=True (deliverables/umdr59/FULL_SUITE_EVIDENCE.json) |
| 6 | Three documents, each with a source reference, the tested head, an evidence reference, the environment, the tools, the budget, the date and a raw-evidence manifest | MET | the three documents carry a Provenance section with those fields and the manifest table (19 files, sha256 each); the generator checks every field on the written files |

The window gate of WP-5 is a stricter rule than exit gate 2 and is reported as it measured: `passed=False`.

## D9 — honesty items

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

## D10 — the close evidence

Each row is rendered from `deliverables/umdr59/CLOSE_EVIDENCE.json` and stays “not measured” until the evidence exists.

| item | verdict | evidence |
| --- | --- | --- |
| The ritual push of the window's commits | MET | the fail-closed ritual before every push: the records-and-documents push of ea6065b passed and pushed (scripts/umdr59_ritual_push.log — RITUAL: PASS — pushed; origin/main read back ea6065b); the close + publication pushes run the same command (scripts/umdr58_push.sh) |
| CI green on the work head, read from the API | MET | CI run 47761495162 (201) green on the close head d2b9db47e166 (the records, the battery, the full-suite record, the close and the version re-bind in one push); the publication-CI row below covers the record commit |
| The campaign-path battery | MET | deliverables/umdr59/FIELD_CAMPAIGN_RECORDS/battery_run37/ (run_files + pipeline + battery37_job.log, redacted 6/0); the r3 residue-allowlist entry rides the same commit |
| The full-suite record | MET | 10624 collected / 10624 executed / 10615 passed / 0 failed, accounting_consistent=true, coverage 78.22% over the 72% floor; both re-bind gates green as measured (the suite_count lag 165 < the 200 threshold); one honest disclosure: the tree at test start carried only the dead-code scanner's umdr42 ordering residue (recorded verbatim in tree_status_sample_at_test_start, no source file dirty) |
| The v0.57.0 publication | MET | tag v0.57.0 on the green head d2b9db47e166 + Release 472458515 + PUBLICATION.json (schema webpent.publication.v1) bound to CI run 47761495162/head; the publication record commit is pure bookkeeping on the green head (the 58 pattern) |

## D11 — residuals carried forward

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
| Date | 2026-12-07T03:23:46+00:00 (the record); 2026-12-07T15:00:03+00:00 (this render) |
| Purpose | the UM-DR-59 window register — its determinism and drift decisions |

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

