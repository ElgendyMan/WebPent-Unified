#!/usr/bin/env python3
"""UM-DR-53 §4 B2.1 — measure the WebGoat coverage behind the auth wall.

The legal path, only (the mission's law: a wall bypass is forbidden
even when the result drowns in it): the lab's OWN registration feature
creates a fresh account, the lab's OWN login workflow issues its own
session, and then — through that session only — the behind-wall
surface is probed and counted. Every request is monitored; the record
is the raw evidence.

Writes: deliverables/umdr53/run_files/webgoat_authwall.json
"""
from __future__ import annotations

import argparse
import contextlib
import http.cookiejar
import json
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src"))


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """urllib's classic gotcha: a Set-Cookie arriving on a 302 hop is
    DROPPED — the redirect handler follows internally without passing
    the intermediate response through the cookie processor. The
    session flow below follows hops MANUALLY and captures every
    Set-Cookie on the way."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_NO_REDIRECT = urllib.request.build_opener(_NoRedirect)


class _HeadersView:
    """email.message view for http.cookiejar cookie extraction."""

    def __init__(self, headers) -> None:
        self._headers = headers

    def get_all(self, name, failobj=None):
        return self._headers.get_all(name, failobj)

    def items(self):
        return list(self._headers.items())

    def info(self):
        # UM-DR-57 (W3, register W3/E1): the cookiejar protocol —
        # CookieJar.extract_cookies reads the headers through
        # response.info(). Without this method every capture raised
        # AttributeError inside contextlib.suppress, so NO cookie ever
        # entered the jar: batteries 25-28 measured 'cookies issued: []'
        # on every session request, and a login that succeeds (the
        # source-verified 302 to /welcome.mvc) was recorded as blocked.
        return self


class UrllibHttp:
    """The urllib transport. ONE persistent jar carries the lab's own
    session (register → login → authenticated probes); anonymous probes
    are stateless (no jar). Session VALUES never leave this class —
    the record carries cookie NAMES only."""

    _MAX_HOPS = 6

    def __init__(self, timeout: float = 10.0) -> None:
        self.timeout = timeout
        self._jar = http.cookiejar.CookieJar()

    def _capture_set_cookies(self, resp) -> None:
        for raw in resp.headers.get_all("Set-Cookie") or []:
            # feed each Set-Cookie line to the jar via a minimal
            # response-like object (the standard cookiejar protocol)
            msg = __import__("email.message", fromlist=["Message"]).Message()
            msg["Set-Cookie"] = raw
            resp_like = _HeadersView(msg)
            request = urllib.request.Request(resp.geturl() or "")
            with contextlib.suppress(Exception):  # one bad cookie never kills the flow
                self._jar.extract_cookies(resp_like, request)

    def _cookie_header(self) -> str:
        return "; ".join(f"{c.name}={c.value}" for c in self._jar)

    def session_cookie_names(self) -> tuple[str, ...]:
        """The jar's session cookie NAMES — never the values.

        UM-DR-57 (W3, round 2): the lab issues the session at
        REGISTRATION (request.login() inside the controller), so a
        successful login POST reuses it and issues nothing — the login
        predicate needs to see the carried session by name, while the
        values stay inside this class (the record's own law)."""
        return tuple(sorted({c.name for c in self._jar}))

    def _open_manual(
        self, req: urllib.request.Request,
    ) -> tuple[int, str, str, tuple[str, ...]]:
        """Follow hops MANUALLY, capturing every Set-Cookie (the
        urllib auto-redirect drops cookies set on 302 hops)."""
        before = {(c.domain, c.name) for c in self._jar}
        url = req.full_url
        body, status, final_url = "", 0, url
        for _ in range(self._MAX_HOPS):
            if self._jar:
                req.add_header("Cookie", self._cookie_header())
            try:
                resp = _NO_REDIRECT.open(req, timeout=self.timeout)
            except urllib.error.HTTPError as exc:  # 4xx/5xx are outcomes
                resp = exc
            with resp:
                self._capture_set_cookies(resp)
                status = resp.status if hasattr(resp, "status") else resp.code
                final_url = resp.geturl() or url
                if 300 <= status < 400:
                    location = resp.headers.get("Location")
                    if not location:
                        break
                    url = urllib.parse.urljoin(url, location)
                    req = urllib.request.Request(url, method="GET")
                    continue
                body = resp.read(1_000_000).decode("utf-8", "replace")
                break
        new_names = tuple(sorted(
            c.name for d, c in {(c.domain, c) for c in self._jar}
            if (d, c.name) not in before))
        return status, final_url, body, new_names

    def _open(
        self, req: urllib.request.Request, use_session: bool,
    ) -> tuple[int, str, str, tuple[str, ...]]:
        if use_session:
            # the session flow needs manual hop-following (see _NoRedirect)
            return self._open_manual(req)
        before = {(c.domain, c.name) for c in self._jar}
        opener = urllib.request.build_opener()
        try:
            with opener.open(req, timeout=self.timeout) as resp:
                body = resp.read(1_000_000).decode("utf-8", "replace")
                status, final_url = resp.status, resp.url
        except urllib.error.HTTPError as exc:  # 4xx/5xx are outcomes
            try:
                body = exc.read(1_000_000).decode("utf-8", "replace")
            except Exception:  # pragma: no cover — body unreadable
                body = ""
            status, final_url = exc.code, exc.geturl() or req.full_url
        new_names = tuple(sorted(
            c.name for d, c in {(c.domain, c) for c in self._jar}
            if (d, c.name) not in before))
        return status, final_url, body, new_names

    def get(self, url: str, cookies: dict[str, str] | None = None):
        from webpent.adapters.webgoat.auth_wall import ProbeResult

        req = urllib.request.Request(url, method="GET")
        # a non-empty cookies dict = "with the lab's own session" — the
        # jar owns the values; anonymous probes stay stateless
        status, final_url, body, names = self._open(
            req, use_session=bool(cookies))
        return ProbeResult(status, final_url, body, names)

    def post_form(self, url: str, fields: dict[str, str],
                  cookies: dict[str, str] | None = None):
        from webpent.adapters.webgoat.auth_wall import ProbeResult

        data = urllib.parse.urlencode(fields).encode()
        req = urllib.request.Request(
            url, data=data, method="POST",
            headers={"Content-Type": "application/x-www-form-urlencoded"})
        # register + login flow through the jar so the lab's own
        # Set-Cookie (the LessonSession) persists for the probes
        status, final_url, body, names = self._open(req, use_session=True)
        return ProbeResult(status, final_url, body, names)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", required=True)
    ap.add_argument("--out", default="deliverables/umdr53/run_files")
    ap.add_argument("--username",
                    default=f"umdr53-scout-{uuid.uuid4().hex[:8]}")
    args = ap.parse_args()

    # UM-DR-57 (W4/E1): the sealed Scope Manifest is read BEFORE this
    # measurement launches anything at the target — an out-of-scope
    # target is refused by name and a manifest whose seal does not
    # verify authorizes nothing (fail-closed twice). The engine-level
    # wiring (the frozen shared transport) is a declared thaw away —
    # named in the W4 verdict's limitations, not silently skipped.
    from webpent.engagement import (
        UMDR57_LAB_PROFILE,
        ScopeManifest,
        require_in_scope,
    )
    require_in_scope(args.url, ScopeManifest.seal(UMDR57_LAB_PROFILE))


    from webpent.adapters.webgoat.auth_wall import measure_auth_wall

    started = time.monotonic()
    username = args.username
    # the lab's validator contract (the pinned image's UserForm source,
    # verified field-by-field): username ^[a-z0-9-]*$ in 6..45; the
    # password is capped at @Size(min=6, max=10) — the battery
    # measured a rejection with a 34-char password (the validator
    # re-renders the form, HTTP 200, landing back on register.mvc);
    # agree is @NotNull (the form's checkbox value "agree")
    password = f"sc{uuid.uuid4().hex[:8]}"  # exactly 10 chars: within 6..10
    try:
        record = measure_auth_wall(UrllibHttp(), args.url, username,
                                   password)
    except (urllib.error.URLError, OSError) as exc:
        print(f"[authwall] INFRA FAILURE — lab unreachable: {exc}")
        return 1

    record["measured_by"] = "scripts/umdr53_w2_webgoat_authwall.py"
    record["elapsed_s"] = round(time.monotonic() - started, 3)
    record["username_shape"] = re.sub(r"-[0-9a-f]{8}$", "-<hex>",
                                      username)
    out = REPO / args.out
    out.mkdir(parents=True, exist_ok=True)
    path = out / "webgoat_authwall.json"
    path.write_text(json.dumps(record, indent=1, ensure_ascii=False))
    cov = record["coverage"]
    print(f"[authwall] login_workflow={record['login_workflow']} | "
          f"wall_enforced={record['wall_enforced']} | "
          f"anon denied={cov['anonymous']['denied']}/{cov['anonymous']['probed']} | "
          f"auth served={cov['authenticated']['served']}/{cov['authenticated']['probed']} | "
          f"lesson_paths={cov['authenticated']['lesson_paths_enumerated']} | "
          f"verdict={record['b2_1_verdict'].split(' (')[0]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
