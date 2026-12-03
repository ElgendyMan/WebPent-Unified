"""UM-DR-57 (W3) — the auth-wall transport speaks the cookiejar protocol.

Batteries 25-28 (and window 53 before them) measured ``cookies issued:
[]`` on every session request: ``_HeadersView`` had no ``info()``, so
``CookieJar.extract_cookies -> make_cookies -> response.info()`` raised
AttributeError inside ``contextlib.suppress`` — no cookie ever entered
the jar, every hop went out anonymous, and a login that succeeds (the
source-verified 302 to ``/welcome.mvc``) was recorded as ``blocked``.

The cookie values below are fixtures (the scanner's own sentinel);
no real session value rides in this file.
"""
from __future__ import annotations

import importlib.util
import sys
from email.message import Message
from pathlib import Path
from types import SimpleNamespace

SCRIPT = (Path(__file__).resolve().parents[1]
          / "scripts/umdr53_w2_webgoat_authwall.py")
JSESSIONID = "JSESSIONID=fixture-0123456789; Path=/WebGoat; HttpOnly"


def _load():
    spec = importlib.util.spec_from_file_location(
        "umdr53_w2_webgoat_authwall", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _response(set_cookie, url="http://127.0.0.1:8080/WebGoat/login"):
    headers = Message()
    if set_cookie:
        headers["Set-Cookie"] = set_cookie
    return SimpleNamespace(headers=headers, geturl=lambda: url)


def test_a_set_cookie_enters_the_jar_through_the_protocol() -> None:
    http = _load().UrllibHttp()
    http._capture_set_cookies(_response(JSESSIONID))
    assert http._cookie_header() == "JSESSIONID=fixture-0123456789"


def test_the_jar_carries_the_session_across_requests() -> None:
    http = _load().UrllibHttp()
    http._capture_set_cookies(_response(JSESSIONID))
    http._capture_set_cookies(
        _response("XSRF-TOKEN=fixture-abcdefgh1234; Path=/"))
    header = http._cookie_header()
    assert "JSESSIONID=fixture-0123456789" in header
    assert "XSRF-TOKEN=fixture-abcdefgh1234" in header


def test_an_empty_or_bad_cookie_line_never_kills_the_capture() -> None:
    http = _load().UrllibHttp()
    http._capture_set_cookies(_response(""))
    http._capture_set_cookies(_response(JSESSIONID))
    assert http._cookie_header() == "JSESSIONID=fixture-0123456789"


def test_the_view_exposes_the_cookiejar_protocol_itself() -> None:
    view = _load()._HeadersView(Message())
    assert view.info() is view
