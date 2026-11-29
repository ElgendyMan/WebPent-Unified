"""UM-DR-53 §4 B2.1 — the WebGoat behind-the-wall measurement, tested.

The contract (the mission's words): legal login as a WORKFLOW step,
monitored sessions, then the authenticated coverage measured behind
the wall — closed by evidence or declared BLOCKED with the documented
attempt. Bypassing the authorization wall is forbidden; the module
enforces it by construction (it only registers + logs in through the
lab's own features and then MEASURES).

The transport is injected (HttpProbe) — no network I/O in tests; the
fake below scripts the lab's honest behaviors: the wall turning
anonymous probes away, the legal register→login workflow, the
authenticated lesson menu, and (honestly) the failure shapes.
"""
from __future__ import annotations

import json
from typing import Any

from webpent.adapters.webgoat.auth_wall import (
    BEHIND_WALL_PROBES,
    ProbeResult,
    measure_auth_wall,
)

BASE = "http://127.0.0.1:8080"


class FakeLab:
    """The scripted pinned-lab behaviors (no network, no bypass)."""

    def __init__(self, *, wall: bool = True, register_ok: bool = True,
                 login_ok: bool = True, menu_lessons: int = 3) -> None:
        self.wall = wall
        self.register_ok = register_ok
        self.login_ok = login_ok
        self.menu_lessons = menu_lessons
        self.session_cookie = "JSESSIONID=abc123"

    def _login_page(self) -> str:
        return "<html>login</html>"

    def _menu(self) -> str:
        links = "".join(
            f'href="/WebGoat/lesson/Lesson{i}/1.mvc"' for i in range(
                self.menu_lessons))
        return json.dumps({"lessonList": links})

    def get(self, url: str,
            cookies: dict[str, str] | None = None) -> ProbeResult:
        path = url[len(BASE):]
        authenticated = bool(cookies)  # the lab's own session
        if "lessonmenu" in path and authenticated:
            return ProbeResult(200, url, body=self._menu())
        if not self.wall or authenticated:
            return ProbeResult(200, url, body="<html>app</html>")
        return ProbeResult(302, f"{BASE}/WebGoat/login",
                           body=self._login_page())

    def post_form(self, url: str, fields: dict[str, str],
                  cookies: dict[str, str] | None = None) -> ProbeResult:
        if url.endswith("/register.mvc"):
            # the lab's validator contract: agree is REQUIRED (the
            # pinned image's own form) and the username/password
            # shapes are validated — a rejection re-renders the form
            if not self.register_ok or fields.get("agree") != "agree":
                return ProbeResult(200, url,
                                   body="user already exists")
            return ProbeResult(302, f"{BASE}/WebGoat/login", body="")
        if url.endswith("/login"):
            if not self.login_ok:
                return ProbeResult(
                    302, f"{BASE}/WebGoat/login?error",
                    body=self._login_page())
            return ProbeResult(
                302, f"{BASE}/WebGoat/start.mvc", body="",
                set_cookie_names=("JSESSIONID",))
        raise AssertionError(f"unexpected post: {url}")


class TestTheHappyMeasurement:
    """Register→login→measure: the legal path yields the delta."""

    def _record(self) -> dict[str, Any]:
        return measure_auth_wall(
            FakeLab(), BASE, "umdr53-scout", "scout-password-1")

    def test_the_legal_workflow_yields_the_session_and_the_delta(self) -> None:
        record = self._record()
        assert record["login_workflow"] == "registered+logged_in"
        assert record["wall_enforced"] is True
        assert record["coverage"]["anonymous"] == {
            "probed": 4, "denied": 4, "served": 0}
        auth = record["coverage"]["authenticated"]
        assert auth["probed"] == 4
        assert auth["served"] == 4
        assert auth["denied"] == 0
        assert auth["lesson_paths_enumerated"] == 3
        assert record["b2_1_verdict"].startswith("VERIFIED")

    def test_every_probe_of_the_declared_surface_happened(self) -> None:
        record = self._record()
        probed = {r["url"][len(BASE):] for r in record["requests"]
                  if r["phase"].endswith("probe")}
        expected = {path for path, _ in BEHIND_WALL_PROBES}
        assert probed == expected

    def test_the_session_is_monitored_every_request(self) -> None:
        record = self._record()
        assert record["requests"], "no monitored requests"
        for r in record["requests"]:
            for key in ("phase", "method", "url", "status", "final_url"):
                assert key in r, f"unmonitored request: missing {key}"
        phases = [r["phase"] for r in record["requests"]]
        assert phases[0] == "anonymous_probe"
        assert "register" in phases and "login" in phases
        assert phases[-1] == "authenticated_probe"

    def test_the_record_is_json_safe(self) -> None:
        json.dumps(self._record())


class TestTheHonestFailures:
    """BLOCKED shapes are recorded, never papered over."""

    def test_login_failure_blocks_the_measurement_honestly(self) -> None:
        record = measure_auth_wall(
            FakeLab(login_ok=False), BASE, "u", "p")
        assert record["login_workflow"].startswith("blocked")
        assert record["coverage"]["authenticated"]["probed"] == 0
        assert record["coverage"]["authenticated"]["served"] == 0
        assert record["b2_1_verdict"].startswith("BLOCKED")

    def test_registration_failure_blocks_before_login(self) -> None:
        record = measure_auth_wall(
            FakeLab(register_ok=False), BASE, "taken", "p")
        assert "blocked" in record["login_workflow"]
        assert "register: re-landed on register.mvc (HTTP 200)" in (
            record["login_workflow"])
        assert record["coverage"]["authenticated"]["probed"] == 0
        assert record["b2_1_verdict"].startswith("BLOCKED")

    def test_a_missing_wall_is_recorded_not_hidden(self) -> None:
        record = measure_auth_wall(
            FakeLab(wall=False), BASE, "u", "p")
        assert record["wall_enforced"] is False
        assert record["coverage"]["anonymous"]["served"] == 4
        # the lab still serves the authenticated probes — recorded
        assert record["coverage"]["authenticated"]["served"] == 4
        assert record["b2_1_verdict"].startswith("VERIFIED")


class TestTheProbeSurface:
    """The declared surface matches the pinned image's controllers."""

    def test_every_probe_path_is_a_behind_wall_surface(self) -> None:
        for path, role in BEHIND_WALL_PROBES:
            assert path.startswith("/WebGoat/")
            assert role.strip(), f"unnamed probe: {path}"
        assert any("lessonmenu" in p for p, _ in BEHIND_WALL_PROBES)
        assert all("/login" not in p for p, _ in BEHIND_WALL_PROBES), (
            "the login page itself is not a behind-wall probe")
