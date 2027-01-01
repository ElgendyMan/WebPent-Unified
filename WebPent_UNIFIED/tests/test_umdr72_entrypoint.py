"""UM-DR-72 — the declared entry point: the structural rule, the frozen
reader and the campaign record.

The window's law: the crawl starts from the DECLARED entry point and
records what it finds — the operator's declaration in the identity file
(``operator_declaration``, first) else the battery's own deployment
configuration (``deployment_config``); every non-applicable case refused
by name (``entrypoint_invalid``, ``entrypoint_origin_mismatch``); zero
application knowledge (no app/lab/parameter literal anywhere); the
credentials never enter the record.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

REPO = Path(__file__).resolve().parents[1]
ACCOUNT_NAME = "umdr72-" + "operator-account"
PLACEHOLDER = "umdr72-" + "not-a-real-value"


def _campaign(name: str):
    script = REPO / "scripts" / "umdr49_real_campaign.py"
    spec = importlib.util.spec_from_file_location(name, script)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


# ---------------------------------------------------------------------------
# the structural rule — a pure function of two strings
# ---------------------------------------------------------------------------


def test_no_declaration_is_the_deployment_configuration() -> None:
    r = _campaign("umdr72_rule_0")._resolve_entrypoint("http://127.0.0.1:8080", "")
    assert r == {
        "url": "http://127.0.0.1:8080",
        "source": "deployment_config",
        "deployment_url": "http://127.0.0.1:8080",
        "refusal": None,
    }


def test_an_absolute_same_origin_declaration_wins() -> None:
    r = _campaign("umdr72_rule_1")._resolve_entrypoint(
        "http://127.0.0.1:8080", "http://127.0.0.1:8080/WebGoat"
    )
    assert r == {
        "url": "http://127.0.0.1:8080/WebGoat",
        "source": "operator_declaration",
        "deployment_url": "http://127.0.0.1:8080",
        "refusal": None,
    }


def test_a_relative_declaration_resolves_against_the_deployment_url() -> None:
    r = _campaign("umdr72_rule_2")._resolve_entrypoint("http://127.0.0.1:8080", "/door")
    assert r["url"] == "http://127.0.0.1:8080/door"
    assert r["source"] == "operator_declaration"
    assert r["refusal"] is None


@pytest.mark.parametrize(
    "other",
    [
        "http://127.0.0.1:9090/elsewhere",  # another port on the same host
        "http://127.0.0.2:8080/door",  # another host
        "https://127.0.0.1:8080/door",  # another scheme
    ],
)
def test_a_declaration_outside_the_deployment_origin_is_refused_by_name(other: str) -> None:
    r = _campaign("umdr72_rule_3")._resolve_entrypoint("http://127.0.0.1:8080", other)
    assert r["refusal"] == "entrypoint_origin_mismatch"
    assert r["url"] == "http://127.0.0.1:8080"
    assert r["source"] == "deployment_config"


@pytest.mark.parametrize(
    "declared",
    [
        "ftp://127.0.0.1:8080/door",  # not http(s)
        "http://[::1",  # unparseable
        "http://127.0.0.1:notaport/door",  # an invalid port
        "/door",  # resolves inside the deployment origin -> NOT invalid (guard for the guard)
    ],
)
def test_an_unresolvable_declaration_is_refused_by_name(declared: str) -> None:
    r = _campaign("umdr72_rule_4")._resolve_entrypoint("http://127.0.0.1:8080", declared)
    if declared == "/door":
        assert r["refusal"] is None and r["url"] == "http://127.0.0.1:8080/door"
    else:
        assert r["refusal"] == "entrypoint_invalid"
        assert r["url"] == "http://127.0.0.1:8080"
        assert r["source"] == "deployment_config"


# ---------------------------------------------------------------------------
# the frozen reader — the declaration alone, in memory only
# ---------------------------------------------------------------------------


def _reader(monkeypatch, path: str):
    import webpent.shared.identity_provisioning as ip

    monkeypatch.setattr(ip, "get_settings", lambda: SimpleNamespace(authorized_identity_file=path))
    return ip.read_declared_entrypoint


def test_the_reader_returns_the_declaration_alone(tmp_path, monkeypatch) -> None:
    f = tmp_path / "identity.json"
    f.write_text(
        json.dumps(
            {
                "username": ACCOUNT_NAME,
                "password": PLACEHOLDER,
                "login_endpoint": "/login",
                "entrypoint": "/door",
            }
        )
    )
    assert _reader(monkeypatch, str(f))() == "/door"


def test_the_reader_declares_nothing_without_the_field(tmp_path, monkeypatch) -> None:
    f = tmp_path / "identity.json"
    f.write_text(json.dumps({"username": ACCOUNT_NAME, "password": PLACEHOLDER}))
    assert _reader(monkeypatch, str(f))() == ""
    f.write_text(json.dumps({"username": ACCOUNT_NAME, "password": PLACEHOLDER, "entrypoint": 42}))
    assert _reader(monkeypatch, str(f))() == ""  # not a string declares nothing


@pytest.mark.parametrize("content", ["[]", "not json", '{"entrypoint": " "}', "{}"])
def test_the_reader_declares_nothing_on_an_unusable_file(tmp_path, monkeypatch, content) -> None:
    f = tmp_path / "identity.json"
    f.write_text(content)
    assert _reader(monkeypatch, str(f))() == ""


def test_the_reader_declares_nothing_when_the_channel_is_off(tmp_path, monkeypatch) -> None:
    assert _reader(monkeypatch, "")() == ""
    assert _reader(monkeypatch, str(tmp_path / "absent.json"))() == ""


def test_the_reader_is_exported() -> None:
    import webpent.shared.identity_provisioning as ip

    assert "read_declared_entrypoint" in ip.__all__


# ---------------------------------------------------------------------------
# the campaign record — the source named, the credentials never present
# ---------------------------------------------------------------------------


def _record(tmp_path, monkeypatch, identity_file: Path | None):
    module = _campaign("umdr72_campaign_record")
    import webpent.cli.unified_hunt as unified_hunt
    import webpent.shared.identity_provisioning as ip

    captured: dict = {}

    def fake_hunt(**kwargs):
        captured.update(kwargs)
        return {"findings_detail": []}

    monkeypatch.setattr(unified_hunt, "run_unified_hunt", fake_hunt)
    monkeypatch.setattr("webpent.shared.http.outbound_request_count", lambda: 0)
    monkeypatch.setattr(
        ip,
        "get_settings",
        lambda: SimpleNamespace(
            authorized_identity_file=str(identity_file) if identity_file else ""
        ),
    )
    out = tmp_path / "run_files"
    argv_keep = sys.argv
    sys.argv = [
        "umdr49_real_campaign.py",
        "--app",
        "testapp",
        "--url",
        "http://t.test",
        "--run",
        "1",
        "--out",
        str(out),
    ]
    try:
        rc = module.main()
    finally:
        sys.argv = argv_keep
    assert rc == 0
    path = out / "testapp_run1.json"
    return (
        json.loads(path.read_text(encoding="utf-8")),
        path.read_text(encoding="utf-8"),
        captured,
    )


def test_the_record_names_the_deployment_configuration_when_nothing_is_declared(
    tmp_path, monkeypatch
) -> None:
    record, _, captured = _record(tmp_path, monkeypatch, None)
    assert record["schema"] == "umdr49-real-campaign/1.5.0"
    assert record["entrypoint"] == {
        "url": "http://t.test",
        "source": "deployment_config",
        "deployment_url": "http://t.test",
        "refusal": None,
    }
    assert record["target_url"] == "http://t.test"
    assert captured["url"] == "http://t.test"


def test_the_record_starts_where_the_operator_declared_and_never_carries_the_credentials(
    tmp_path, monkeypatch
) -> None:
    f = tmp_path / "identity.json"
    f.write_text(
        json.dumps(
            {
                "username": ACCOUNT_NAME,
                "password": PLACEHOLDER,
                "login_endpoint": "/login",
                "entrypoint": "http://t.test/door",
            }
        )
    )
    record, text, captured = _record(tmp_path, monkeypatch, f)
    assert record["entrypoint"]["source"] == "operator_declaration"
    assert record["entrypoint"]["refusal"] is None
    assert record["target_url"] == "http://t.test/door"
    assert captured["url"] == "http://t.test/door"  # the hunt itself started there
    assert ACCOUNT_NAME not in text and PLACEHOLDER not in text  # the secrets law


def test_the_record_refuses_a_declaration_outside_the_deployment_origin(
    tmp_path, monkeypatch
) -> None:
    f = tmp_path / "identity.json"
    f.write_text(
        json.dumps(
            {"username": ACCOUNT_NAME, "password": PLACEHOLDER, "entrypoint": "http://elsewhere.test/door"}
        )
    )
    record, text, captured = _record(tmp_path, monkeypatch, f)
    assert record["entrypoint"]["refusal"] == "entrypoint_origin_mismatch"
    assert record["entrypoint"]["source"] == "deployment_config"
    assert record["target_url"] == "http://t.test"
    assert captured["url"] == "http://t.test"
    assert ACCOUNT_NAME not in text and PLACEHOLDER not in text
