# UM-DR-59 — Surface Discovery Coverage and Recall

## The question and the measured answer

Discovery recall asks one narrow question: of the operations a frozen, versioned corpus says the target has, how many did the scan learn about? It is reported apart from the vulnerability recall of the seeded campaign, because a surface can be discovered and still hold an undetected flaw, and a flaw can be proven on a surface no crawl reached when a schema document names it.

| measure | vulnerable twin | clean twin |
| --- | --- | --- |
| corpus operations | 19 | 19 |
| discovered (listed by the schema channel or reached by a request) | 19 of 19 | 19 of 19 |
| discovery recall | 1.000 | 1.000 |
| schema-channel recall | 1.000 | 1.000 |
| crawl-channel recall (reached by a request) | 0.526 | 0.526 |
| discovery requests | 52 | 52 |

Every one of the 19 corpus operations was discovered through the schema channel. The GET crawl reached 10 operations; the 9 non-GET operations are outside what a GET-only channel can exercise. The two twins answer identically (every operation holds the same state on both).

One reading caution belongs here. The crawl requests a templated operation with the placeholder exactly as the schema document spells it, so what it reaches is the template, never a real instance: `GET /api/orders/{id}` answered [404] once signed in; `GET /api/invoices/{id}` answered [404] once signed in; `GET /api/tenants/{tenant}/projects` answered [404] once signed in. The driver's rule records those operations as `tested` because a request reached them and was not refused, and that state must not be read as a real object having been exercised. The concrete instance identifiers of the seeded campaign come from the hypothesis supply, not from the crawl.

## Method

The existing read-only discovery module (`webpent.shared.http_discovery.discover_http_surface`: a GET crawl with the schema channel through the target's OpenAPI document) ran twice against each fresh twin of the seed lab: once anonymous and once with a signed-in fixture principal. No discovery code was written for this window. The lab's own handler recorded every request that reached it (method, path, query names, status and the served authentication state; never a header or a body), and every number below is counted from that log and from the discovery result.

The corpus is frozen and versioned (`umdr59-known-surface/1.0.0`, 2026-12-06, 19 operations on 18 paths); its digest in the record is `sha256:14323a55af1a8ae00c9a8d648ced6436bd7334ff8465b9684905a352c38ace41`. It describes the lab exactly because the lab was built beside it, which is also the limit of the measurement (see the last section).

Each corpus operation receives exactly one state, by the driver's fixed rule: an operation no request reached and that is not a GET is `not_applicable` (a GET-only channel cannot exercise it); an unreached templated operation is `unknown` (no concrete instance is known to request); an unreached concrete operation is `discovered` when the schema channel listed it and `not_discovered` otherwise; an operation whose every status was 401 or 403 is `blocked`; every other reached operation is `tested`. An operation counts as discovered when the schema channel listed it or a request reached it.

The two passes: anonymous — 18 pages, 18 endpoints, 19 schema routes, 0 errors; authenticated — 18 pages, 7 endpoints, 19 schema routes, 0 errors; both in `read_only_discovery` mode.

## Every corpus operation and its measured state (vulnerable twin)

| # | operation | auth class | in schema | state | requests | anonymous statuses | authenticated statuses |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | `GET /` | public | yes | `tested` | 2 | [200] | [200] |
| 2 | `GET /openapi.json` | public | yes | `tested` | 4 | [200] | [200] |
| 3 | `GET /api/health` | public | yes | `tested` | 2 | [200] | [200] |
| 4 | `POST /api/auth/login` | public | yes | `not_applicable` | 0 | [] | [] |
| 5 | `GET /api/greet` | public | yes | `tested` | 2 | [200] | [200] |
| 6 | `GET /api/auth/me` | authenticated | yes | `tested` | 2 | [401] | [200] |
| 7 | `GET /api/products` | authenticated | yes | `tested` | 2 | [401] | [200] |
| 8 | `POST /api/search` | authenticated | yes | `not_applicable` | 0 | [] | [] |
| 9 | `GET /api/orders/{id}` | authenticated | yes | `tested` | 2 | [401] | [404] |
| 10 | `POST /api/orders/{id}/cancel` | authenticated | yes | `not_applicable` | 0 | [] | [] |
| 11 | `GET /api/invoices/{id}` | authenticated | yes | `tested` | 2 | [401] | [404] |
| 12 | `POST /api/admin/users` | admin | yes | `not_applicable` | 0 | [] | [] |
| 13 | `POST /api/v2/admin/users` | admin | yes | `not_applicable` | 0 | [] | [] |
| 14 | `GET /api/tenants/{tenant}/projects` | authenticated | yes | `tested` | 2 | [401] | [404] |
| 15 | `PUT /api/profile` | authenticated | yes | `not_applicable` | 0 | [] | [] |
| 16 | `PUT /api/v2/profile` | authenticated | yes | `not_applicable` | 0 | [] | [] |
| 17 | `POST /api/cart/items` | authenticated | yes | `not_applicable` | 0 | [] | [] |
| 18 | `POST /api/comments` | authenticated | yes | `not_applicable` | 0 | [] | [] |
| 19 | `GET /api/comments` | authenticated | yes | `tested` | 2 | [401] | [200] |

## Coverage by authentication class

| auth class | operations | discovered | tested directly |
| --- | --- | --- | --- |
| admin | 2 | 2 | 0 |
| authenticated | 12 | 12 | 6 |
| public | 5 | 5 | 4 |

Of the 14 operations the corpus marks as protected, the authenticated pass received an answer other than a refusal on 6 (0.429) and the anonymous pass on 0 (0.000); the anonymous pass was refused (401 or 403) on 6 of them and never reached the others, which are not GETs.

## Secondary metrics

| metric | value | how it is counted |
| --- | --- | --- |
| crawl depth (maximum path segments fetched) | 4 | the deepest path in the request log |
| unique useful parameters | none | distinct query parameter names the lab received (the schema declares 3 query parameters; the crawl sent none) |
| coverage cells | 25 | distinct (path template, method, query names) combinations requested |
| requests per new coverage cell | 2.08 | requests divided by coverage cells |
| duplicate request rate | 0.519 | the share of requests that repeat a request (same path template, method and query names) already made |
| requests per pass | anonymous 26, authenticated 26 | anonymous and authenticated, counted at the lab |

The duplicate rate is high by construction: the authenticated pass repeats the anonymous pass's requests on the public operations, because the measurement runs the same discovery twice and compares the passes operation by operation. The empty parameter list is not a property of the lab: its schema document declares 22 parameters on 14 operations, 3 of them query parameters (`name` on `GET /api/greet`, `q` on `GET /api/products`, `sort` on `GET /api/products`), and the crawl sent none. The existing GET crawl requests each operation without a query string or a body and does not instantiate the parameters the schema declares, so an operation was reached only in its parameter-less form. That is a measured limit of the crawl channel, carried forward as a residual.

## The request log, summarized

| served auth state | status | requests |
| --- | --- | --- |
| anonymous | 200 | 16 |
| anonymous | 401 | 22 |
| authenticated | 200 | 25 |
| authenticated | 403 | 1 |
| authenticated | 404 | 20 |
| authenticated | 409 | 1 |
| authenticated | 422 | 1 |

## What this measurement does not claim

The corpus is an author-known fixture surface: the team that wrote the lab also wrote the list of its operations, so the recall measured here validates the mechanism against a known answer and supports no generalization to a target nobody has documented. Four limits follow from the channel itself. The crawl is GET-only, so the write operations are known through the schema channel alone. It sends no parameter value either, so the parameters the schema declares were never exercised and an operation's behaviour with a parameter is outside this measurement. A target that publishes no schema document was not measured, and against such a target the schema channel would contribute nothing. Finally, discovery recall says nothing about detection: the seeded campaign, not this measurement, carries the vulnerability recall.

## Provenance

| field | value |
| --- | --- |
| Source reference | `ElgendyMan/WebPent-Unified`, branch `main`, over the v0.56.0 publication record `3080260`; the window's declared commits `8e58fc26280e`, `651f5c1c2a91`, `7a68b455f821`, `4a9f579c2778`, `cac6dd31027f`, `8e58fc26280e`, `651f5c1c2a91`, `7a68b455f821`, `4a9f579c2778`, `cac6dd31027f`, `ea6065b688c8`, `5a61a4b125db`, `7a07e7b28748`, `e578eb46aa98`, `80dca18cd2df`, `d2b9db47e166` (opening, validators, thaws, frozen protocol, re-freeze, lab + drivers + pins, report wording fix, the opening (the MAIN register's window decision), the validators, the declared thaws, the frozen protocol (round 1), the BUILD_INFO re-freeze, round 1, the frozen seed lab, the discovery + campaign drivers, the OWASP pins, the gated reports' wording fix (three defects found on review), the WP-2 documents + the official seeded campaign records, the dependency gate's advisories — the filelock locked dep bump, the campaign-path battery #37 evidence + the residue allowlist entry, the WP-5 full-suite record, the v0.57.0 version SSOT re-bind (refreeze round 3), the v0.57.0 publication record (this commit)) |
| Tested head | `cac6dd31027f493c548cf585fa806af2f64ce974` — the seeded verification ran on this commit; the worktree's dirty flag when the measurement started: False (clean) |
| Evidence reference | `deliverables/umdr59/SEED_CAMPAIGN_RECORDS/seed_campaign_records.json` (schema `webpent.umdr59.seed_campaign.v1`), the per-campaign report folders and `RAW_EVIDENCE_MANIFEST.json` (every file's sha256, listed below) |
| Environment | Python 3.12.16; Linux-5.10.134-013.15.kangaroo.al8.x86_64-x86_64-with-glibc2.41; package version 0.56.0; the seed lab `umdr59-seed-lab/1.0.0` (design frozen 2026-12-06) on an ephemeral loopback port, one fresh server per campaign |
| Tools | `deterministic-family-validators/1.0.0` (the deterministic validators); `webpent.shared.http_discovery.discover_http_surface` (the existing read-only discovery module); the production AVI decision path, CausalGuard, the ProofBundle seal, the ReplayVerifier and the UM-DR-58 report gate. No external scanner was invoked (the campaign driver names none) |
| Budget | 136 HTTP requests received by the lab across the four campaigns (vulnerable_ungated 34 = 4 principal logins + 10 decisions x 3 roles, vulnerable_discovery_gated 34 = 4 principal logins + 10 decisions x 3 roles, clean_ungated 34 = 4 principal logins + 10 decisions x 3 roles, clean_discovery_gated 34 = 4 principal logins + 10 decisions x 3 roles); 104 discovery requests; 23.14 s for the four campaigns |
| Date | 2026-12-07T03:23:46+00:00 (the record); 2026-12-07T15:00:09+00:00 (this render) |
| Purpose | WP-1 — surface discovery coverage and recall against the frozen corpus |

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

