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


class UrllibHttp:
    """The urllib transport. ONE persistent jar carries the lab's own
    session (register → login → authenticated probes); anonymous probes
    are stateless (no jar). Session VALUES never leave this class —
    the record carries cookie NAMES only."""

    def __init__(self, timeout: float = 10.0) -> None:
        self.timeout = timeout
        self._jar = http.cookiejar.CookieJar()

    def _open(
        self, req: urllib.request.Request, use_session: bool,
    ) -> tuple[int, str, str, tuple[str, ...]]:
        before = {(c.domain, c.name) for c in self._jar}
        if use_session:
            opener = urllib.request.build_opener(
                urllib.request.HTTPCookieProcessor(self._jar))
        else:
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
