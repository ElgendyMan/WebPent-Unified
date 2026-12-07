"""UM-DR-59 — the frozen seed lab's own contract (WP-5 fixtures).

The lab is the ground truth the whole window measures against: its corpus and
manifest digests are pinned, every seeded case declares the outcome each twin
must produce, and the discovery gate can only supply a case whose route the
surface scan learned.
"""
from __future__ import annotations

import hashlib
import json
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from benchmarks.umdr59_seed_lab import umdr59_seed_target as lab

LAB_DIR = Path(lab.__file__).resolve().parent
CORPUS_SHA256 = "14323a55af1a8ae00c9a8d648ced6436bd7334ff8465b9684905a352c38ace41"


def _post(base: str, path: str, payload: dict) -> tuple[int, dict]:
    request = urllib.request.Request(
        f"{base}{path}", data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(request, timeout=8.0) as response:  # noqa: S310
        return response.status, json.loads(response.read().decode("utf-8"))


def test_frozen_corpus_matches_its_pin_and_lists_every_api_route() -> None:
    raw = (LAB_DIR / "known_surface_corpus.json").read_bytes()
    assert hashlib.sha256(raw).hexdigest() == CORPUS_SHA256
    corpus = json.loads(raw)
    assert corpus["lab_version"] == lab.LAB_VERSION
    assert corpus["route_count"] == len(corpus["routes"]) == len(lab.API_ROUTES) == 19
    assert {route["key"] for route in corpus["routes"]} == {
        f"{route['method']} {route['path']}" for route in lab.API_ROUTES}


def test_every_seed_case_declares_both_expected_outcomes() -> None:
    assert len(lab.SEED_CASES) == 10
    assert len({case["id"] for case in lab.SEED_CASES}) == 10
    for case in lab.SEED_CASES:
        expected = case["expected_outcome"]
        assert set(expected) == {"vulnerable_twin", "clean_twin"}
        assert expected["vulnerable_twin"] == (
            "INCONCLUSIVE" if case["vulnerability_class"] == "XSS_EXECUTION"
            else "CONFIRMED")
        assert expected["clean_twin"] == (
            "INCONCLUSIVE" if case["vulnerability_class"] == "SQLI_DIFFERENTIAL"
            else "REFUTED")
        assert set(case["requests"]) == {"baseline", "candidate", "negative_control"}
        assert case["defective_key"] in lab.DEFECT_KEYS
        assert case["wstg"].startswith("WSTG-")


def test_hypothesis_supply_is_gated_by_the_discovered_templates() -> None:
    ungated = lab.build_seed_hypotheses(defective=lab.ALL_DEFECTS)
    assert len(ungated) == 10
    assert lab.build_seed_hypotheses(
        defective=lab.ALL_DEFECTS, discovered_templates=frozenset()) == []
    supplied = lab.build_seed_hypotheses(
        defective=lab.ALL_DEFECTS,
        discovered_templates={lab.SEED_CASES[0]["route_template"]})
    assert [item["id"] for item in supplied] == [lab.SEED_CASES[0]["id"]]
    assert supplied[0]["ground_truth_vulnerable"] is True
    assert supplied[0]["expected_outcome"] == (
        lab.SEED_CASES[0]["expected_outcome"]["vulnerable_twin"])


def test_login_serves_a_bearer_token_and_the_document_lists_every_route() -> None:
    server, base = lab.start_seed_server(lab.ALL_DEFECTS)
    try:
        status, payload = _post(base, "/api/auth/login",
                                {"username": "alice", "password": lab.USERS["alice"]["password"]})
        assert status == 200 and payload["token_type"] == "Bearer"
        assert isinstance(payload["token"], str) and payload["token"].count(".") == 2
        with urllib.request.urlopen(f"{base}/openapi.json", timeout=8.0) as response:  # noqa: S310
            document = json.loads(response.read().decode("utf-8"))
        # 18 paths carry 19 operations (/api/comments has two methods)
        operations = {(method.upper(), path) for path, item in document["paths"].items()
                      for method in item}
        assert len(document["paths"]) == 18
        assert operations == {(route["method"], route["path"]) for route in lab.API_ROUTES}
    finally:
        lab.stop_seed_server(server)


@pytest.mark.parametrize("twin,defective", [
    ("vulnerable", lab.ALL_DEFECTS), ("clean", frozenset())])
def test_each_twin_serves_its_own_answer_to_the_object_authorization_case(
        twin: str, defective: frozenset[str]) -> None:
    server, base = lab.start_seed_server(defective)
    try:
        _, payload = _post(base, "/api/auth/login",
                           {"username": "bob", "password": lab.USERS["bob"]["password"]})
        request = urllib.request.Request(
            f"{base}/api/orders/o-alice-1",
            headers={"Authorization": f"Bearer {payload['token']}"})
        try:
            with urllib.request.urlopen(request, timeout=8.0) as response:  # noqa: S310
                status, body = response.status, response.read()
        except urllib.error.HTTPError as exc:
            status, body = exc.code, exc.read()
        if twin == "vulnerable":
            assert status == 200
            assert json.loads(body).get("owner") == "alice"
        else:
            # the enforced twin refuses the non-owner instead of serving the order
            assert status in (403, 404)
    finally:
        lab.stop_seed_server(server)


def test_owasp_pins_name_the_stable_releases_and_cover_every_family() -> None:
    from webpent.production.deterministic_family_validators import DETERMINISTIC_FAMILY_KEYS

    pins = json.loads((LAB_DIR / "owasp_pins.json").read_text(encoding="utf-8"))
    assert pins["schema"] == "webpent.umdr59.owasp_pins.v1"
    for standard, version in (("wstg", "4.2"), ("asvs", "5.0.0")):
        block = pins[standard]
        assert block["version"] == version
        assert len(block["commit"]) == 40 and block["tag"]
        # a pin is a STABLE release, never a draft or a prerelease
        assert not block["release"]["draft"] and not block["release"]["prerelease"]
    # every fixture label is an identifier of the stable v4.2 tree
    for case in lab.SEED_CASES:
        assert pins["fixture_labels"][case["id"]]["wstg"] == case["wstg"]
        assert case["wstg"] in pins["wstg"]["tests"]
    for entry in pins["wstg"]["tests"].values():
        assert entry["path"].startswith("document/") and entry["title"]
        assert entry["stable_url"] == (
            "https://wstg.owasp.org/v4.2/" + entry["path"][len("document/"):-3] + "/")
    # every deterministic family, and every family named NOT_IMPLEMENTED,
    # cites at least one ASVS 5.0.0 requirement that the pin verified
    families = pins["families"]
    assert set(DETERMINISTIC_FAMILY_KEYS) <= set(families)
    assert {"STORED_XSS", "DOM_XSS", "OAUTH_OIDC_FLOW", "SSRF", "FILE_HANDLING"} <= set(families)
    for family, cited in families.items():
        assert cited["asvs"], family
        assert all(identifier in pins["asvs"]["requirements"] for identifier in cited["asvs"])
        assert all(identifier in pins["wstg"]["tests"] for identifier in cited["wstg"]), family
    # the OAuth/OIDC family is the one case with no dedicated stable v4.2 test
    without_wstg = sorted(name for name, cited in families.items() if not cited["wstg"])
    assert without_wstg == ["OAUTH_OIDC_FLOW"]
