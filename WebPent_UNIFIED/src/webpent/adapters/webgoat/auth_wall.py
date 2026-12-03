"""UM-DR-53 §4 B2.1 — the WebGoat behind-the-wall measurement.

The legal, monitored path through the lab's own designed features
(NOTHING here bypasses the authorization wall — the mission forbids
it, and this module enforces it by construction):

1. **Registration** — the lab's public account-registration feature
   (POST ``/WebGoat/register.mvc``, the documented UserForm fields:
   ``username`` / ``password`` / ``matchingPassword``, no CSRF token
   in the shipped templates);
2. **Login** — the lab's own login workflow (POST ``/WebGoat/login``,
   ``username`` / ``password``), yielding the session the lab itself
   issues (a LessonSession cookie);
3. **Measurement** — the same behind-wall probes replayed anonymous
   and then authenticated: the wall's enforcement, the authenticated
   reachability, and the behind-wall surface the lesson tree exposes.

Every request is monitored (method, path, status, final URL) — the
raw record is the evidence. The verdict is honest by construction:

* if an anonymous probe reaches a behind-wall path, ``wall_enforced``
  is ``False`` — recorded, never hidden;
* if the legal login workflow fails, ``login_workflow`` carries the
  failure and NO authenticated coverage is claimed — the B2.1 item
  stays BLOCKED with this documented attempt;
* coverage is only what was measured — no extrapolation.

This is the lab-harness adapter zone (exempt from the zero-knowledge
gate BY DECLARATION): a measurement instrument, never wired into
engine detection. Source of the form contract: the pinned WebGoat
image's own templates (``webgoat/templates/login.html``,
``registration.html``) and ``UserForm`` — extracted from the image,
not guessed.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Protocol

__all__ = [
    "AUTHWALL_SCHEMA",
    "BEHIND_WALL_PROBES",
    "HttpProbe",
    "ProbeResult",
    "measure_auth_wall",
]

AUTHWALL_SCHEMA = "umdr53-authwall/1.0.0"

#: the deterministic behind-wall surface of the pinned WebGoat lab
#: (post-login landing + the authenticated lesson services) — drawn
#: from the image's own controllers, each probe named by its role.
BEHIND_WALL_PROBES: tuple[tuple[str, str], ...] = (
    ("/WebGoat/start.mvc", "post-login landing page"),
    ("/WebGoat/welcome.mvc", "authenticated welcome"),
    ("/WebGoat/service/lessonmenu.mvc", "the lesson menu service"),
    ("/WebGoat/service/lessonoverview.mvc/", "the lesson overview service"),
)

#: statuses that mean "the wall turned an anonymous request away"
_DENIED_STATUSES = frozenset({301, 302, 303, 307, 308, 401, 403})
#: statuses that mean "the request was served"
_SERVED_STATUSES = frozenset({200, 201, 202, 204})

#: the lesson-menu payload carries lesson links — count the distinct
#: lesson paths the authenticated session can enumerate.
_LESSON_PATH_RE = re.compile(r"/WebGoat/lesson/[A-Za-z0-9_/]+(?:\.mvc)?")


@dataclass(frozen=True)
class ProbeResult:
    """One monitored HTTP exchange — the only currency here."""

    status: int
    final_url: str
    body: str = ""
    set_cookie_names: tuple[str, ...] = ()


class HttpProbe(Protocol):
    """The injectable transport (the script uses urllib + jars; tests
    use a fake — the module itself performs NO network I/O)."""

    def get(
        self, url: str, cookies: dict[str, str] | None = None,
    ) -> ProbeResult: ...

    def post_form(
        self, url: str, fields: dict[str, str],
        cookies: dict[str, str] | None = None,
    ) -> ProbeResult: ...


@dataclass
class _Monitor:
    """The monitored-session ledger — every request, no exceptions."""

    requests: list[dict[str, Any]] = field(default_factory=list)

    def note(self, phase: str, method: str, url: str, result: ProbeResult,
             cookies_used: tuple[str, ...]) -> None:
        self.requests.append({
            "phase": phase,
            "method": method,
            "url": url,
            "status": result.status,
            "final_url": result.final_url,
            "body_length": len(result.body or ""),
            "cookies_used": list(cookies_used),
            "set_cookie_names": list(result.set_cookie_names),
        })


def _denied(result: ProbeResult) -> bool:
    if result.status in _DENIED_STATUSES:
        return True
    # a redirect chain that lands on the login form = the wall
    return bool(re.search(r"/WebGoat/login\b", result.final_url))


def _served(result: ProbeResult) -> bool:
    return result.status in _SERVED_STATUSES and not _denied(result)


def register_account(
    http: HttpProbe, base: str, username: str, password: str,
    monitor: _Monitor,
) -> tuple[bool, str]:
    """The lab's own registration feature — a fresh, legal account.

    Success is MOVING OFF the registration page (the lab redirects to
    the login page after registering); failure is re-landing on the
    form — with a validation error body — under any status, because
    re-rendering the form happens with HTTP 200 too.
    """
    url = f"{base}/WebGoat/register.mvc"
    # the lab's own form contract (extracted from the pinned image's
    # registration.html): username/password/matchingPassword AND the
    # required "agree" checkbox (name=agree value=agree) — the battery
    # measured a rejection without it (the validator re-renders the
    # form, HTTP 200, landing back on register.mvc)
    result = http.post_form(
        url, {"username": username, "password": password,
              "matchingPassword": password, "agree": "agree"},
    )
    monitor.note("register", "POST", url, result, ())
    if re.search(r"register\.mvc\b", result.final_url):
        return (False,
                f"re-landed on register.mvc (HTTP {result.status}) — "
                f"the lab's validator rejected the account")
    return True, f"HTTP {result.status}"


def login(
    http: HttpProbe, base: str, username: str, password: str,
    monitor: _Monitor,
) -> tuple[bool, dict[str, str], str]:
    """The lab's own login workflow — its session, never a bypass.

    A 302 after POSTing the login form is the lab's SUCCESS shape (it
    redirects to the landing page while issuing the session cookie);
    failure is landing back on the login form — with or without an
    error status — or a response that set no session at all.

    UM-DR-57 (W3, round 2, battery #30): the lab issues the session at
    REGISTRATION (``request.login()`` inside the controller), so a
    successful login POST reuses the carried session and issues NO new
    cookie — landing past the form with the transport's jar already
    holding the session is the same legal success. The carried names
    arrive through the transport's optional ``session_cookie_names()``
    (names only; the values never leave the transport).
    """
    result = http.post_form(
        f"{base}/WebGoat/login",
        {"username": username, "password": password},
    )
    monitor.note("login", "POST", f"{base}/WebGoat/login", result, ())
    carried: tuple[str, ...] = ()
    accessor = getattr(http, "session_cookie_names", None)
    if callable(accessor):
        carried = tuple(accessor())
    session = dict.fromkeys(
        tuple(result.set_cookie_names) or carried, "")
    landed_on_login_form = bool(
        re.search(r"/WebGoat/login\b", result.final_url))
    if not session or landed_on_login_form or result.status >= 400:
        return False, {}, (
            f"HTTP {result.status} final={result.final_url} "
            f"(cookies issued: {sorted(result.set_cookie_names)})")
    return True, session, f"HTTP {result.status}"


def measure_auth_wall(
    http: HttpProbe,
    base: str,
    username: str,
    password: str,
) -> dict[str, Any]:
    """The B2.1 measurement: anonymous probes, legal login, then the
    same probes authenticated — the delta is the coverage behind the
    wall, honestly recorded either way."""
    monitor = _Monitor()
    base = base.rstrip("/")

    # 1 — the wall, as the anonymous engine sees it
    anonymous: list[dict[str, Any]] = []
    for path, role in BEHIND_WALL_PROBES:
        result = http.get(f"{base}{path}")
        monitor.note("anonymous_probe", "GET", f"{base}{path}", result, ())
        anonymous.append({
            "path": path, "role": role, "status": result.status,
            "final_url": result.final_url,
            "outcome": "denied" if _denied(result)
            else ("served" if _served(result) else "other"),
        })

    # 2 — the legal workflow: register a fresh account, then login
    registered, register_note = register_account(
        http, base, username, password, monitor)
    logged_in: dict[str, str] = {}
    login_note = "not attempted (registration failed)"
    if registered:
        ok, logged_in, login_note = login(
            http, base, username, password, monitor)
        logged_in_ok = ok
    else:
        logged_in_ok = False

    # 3 — the same probes, authenticated by the lab's own session
    authenticated: list[dict[str, Any]] = []
    lesson_paths: set[str] = set()
    if logged_in_ok:
        for path, role in BEHIND_WALL_PROBES:
            result = http.get(f"{base}{path}", cookies=logged_in)
            monitor.note("authenticated_probe", "GET", f"{base}{path}",
                         result, tuple(sorted(logged_in)))
            authenticated.append({
                "path": path, "role": role, "status": result.status,
                "final_url": result.final_url,
                "outcome": "served" if _served(result)
                else ("denied" if _denied(result) else "other"),
            })
            if _served(result) and "lessonmenu" in path:
                lesson_paths = set(_LESSON_PATH_RE.findall(result.body))

    anonymous_denied = [a for a in anonymous if a["outcome"] == "denied"]
    authenticated_served = [a for a in authenticated
                            if a["outcome"] == "served"]
    login_workflow = (
        "registered+logged_in" if registered and logged_in_ok
        else f"blocked (register: {register_note}; login: {login_note})"
    )
    return {
        "schema": AUTHWALL_SCHEMA,
        "measured_at_utc": datetime.now(timezone.utc).isoformat(),
        "base_url": base,
        "authorization": "legal workflow only — the lab's own "
                          "registration + login features; no wall bypass",
        "login_workflow": login_workflow,
        "wall_enforced": (
            len(anonymous_denied) == len(BEHIND_WALL_PROBES)
            if anonymous else False
        ),
        "coverage": {
            "anonymous": {
                "probed": len(anonymous),
                "denied": len(anonymous_denied),
                "served": len(anonymous) - len(anonymous_denied),
            },
            "authenticated": {
                "probed": len(authenticated),
                "served": len(authenticated_served),
                "denied": len(authenticated) - len(authenticated_served),
                "lesson_paths_enumerated": len(lesson_paths),
            },
        },
        "b2_1_verdict": (
            "VERIFIED (behind the wall measured with the lab's own legal "
            "session)" if logged_in_ok and authenticated_served
            else "BLOCKED (legal login workflow did not yield a session — "
                 "documented attempt, nothing claimed)"
        ),
        "requests": monitor.requests,
        "lesson_paths_sample": sorted(lesson_paths)[:40],
    }
