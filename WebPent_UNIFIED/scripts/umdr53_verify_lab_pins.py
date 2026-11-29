#!/usr/bin/env python3
"""UM-DR-53 A1 — the lab image pins, byte-verified against the registries.

The UM-DR-49 compose carried three FABRICATED image references (a
repository that does not exist and two invented sha256 values): the
root cause of the real-ground pipeline failing 2/2. A typed digest is
never trusted again — every reference in deploy/umdr49/docker-compose.yml
is resolved in its registry and the sha256 of the FETCHED manifest bytes
must equal the pinned digest.

  --write     regenerate deploy/umdr49/lab_pins.json from the registries
              (network; records tag, index digest, amd64 manifest digest,
              image-config digest and the verification method)
  --offline   no network: every compose reference must be
              name@sha256:<64 hex> AND equal the recorded pin (the
              regression guard — used by tests/test_umdr53_lab_pins.py
              and runnable without credentials)
  (default)   network: resolve every reference and byte-verify it
  both modes also check every healthcheck against the image's PROVEN
  tools: the webgoat image declares a curl probe but ships no curl (the
  cause of runs 46207433465 / 46208004336 failing "unhealthy") — a probe
  needing an unproven or absent tool is a GATE FAILURE naming it
  and against compose interpolation (every mode): compose replaces `$NAME`
  in the file before any container exists, so the bash probe written
  with `$status` reached bash with it blank and failed every time (run
  46209778233) — a `$` in a healthcheck that is not `$$` is a GATE
  FAILURE naming the service. The commands are analyzed AFTER the
  interpolation, i.e. as the runtime receives them.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import posixpath
import re
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
COMPOSE = REPO / "deploy" / "umdr49" / "docker-compose.yml"
PINS = REPO / "deploy" / "umdr49" / "lab_pins.json"

IMAGE_RE = re.compile(r"^\s*image:\s*(\S+)", re.MULTILINE)
PINNED_RE = re.compile(r"^[a-z0-9.\-]+(?:/[a-z0-9._\-]+)+@sha256:([0-9a-f]{64})$")
ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
REDIRECT_RE = re.compile(r"^\d*[<>]")
BUILTINS = frozenset((
    "exec", "printf", "exit", "read", "echo", "test", "true", "false",
    "set", "eval", "command", "shift", "return", "break", "continue",
    "local", "export", "unset", "trap", "wait", "cd", "pwd", ":", ".",
    "source", "if", "then", "else", "elif", "fi", "for", "while", "until",
    "do", "done", "case", "esac", "function", "in", "select", "time",
    "!", "[", "[[", "]]", ")", "(", "{", "}",
))
OPERATORS = ("&&", "||", "|", ";")
# compose interpolates the file BEFORE any container exists: `$$` is the
# only way to hand a literal `$` to the shell, `$NAME` / `${NAME}` are
# replaced from the environment — unset means "" (run 46209778233: the
# probe's `$status` reached bash as "" and every probe exited 2)
VARIABLE_RE = re.compile(r"\$([_a-zA-Z][_a-zA-Z0-9]*|\{[^}]*\})")
HEALTHCHECK_RE = re.compile(r"^\s+healthcheck:\s*$")
SERVICE_RE = re.compile(r"^ {2}([A-Za-z0-9][A-Za-z0-9_.-]*):\s*$")
CMD_RE = re.compile(r'"CMD",\s*"([^"]+)"')
CMD_SHELL_RE = re.compile(r'"CMD-SHELL",\s*"((?:[^"\\]|\\.)*)"')
# per-image facts about a digest that --write must carry over untouched
PROBE_KEYS = ("probe_tools", "probe_absent", "probe_tools_note",
              "probe_tools_record")
ACCEPT = ", ".join([
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
])


def _get(url: str, headers: dict | None = None) -> bytes:
    req = urllib.request.Request(url, headers=headers or {})
    with urllib.request.urlopen(req, timeout=120) as r:
        return r.read()


def _auth(ref: str) -> tuple[str, str]:
    """-> (registry api base, bearer token)"""
    name = ref.split("@")[0]
    if name.startswith("ghcr.io/"):
        repo = name[len("ghcr.io/"):]
        tok = _get("https://ghcr.io/token?scope=repository:" + repo + ":pull")
        return "https://ghcr.io/v2/" + repo, json.loads(tok)["token"]
    repo = name[len("docker.io/"):] if name.startswith("docker.io/") else name
    if "/" not in repo:
        repo = "library/" + repo
    tok = _get("https://auth.docker.io/token?service=registry.docker.io"
               "&scope=repository:" + repo + ":pull")
    return ("https://registry-1.docker.io/v2/" + repo,
            json.loads(tok)["token"])


def resolve(ref: str) -> dict:
    """Fetch the manifest BY the pinned digest and verify its bytes."""
    m = PINNED_RE.match(ref)
    if not m:
        raise ValueError(f"not a pinned reference: {ref!r}")
    digest = m.group(1)
    base, token = _auth(ref)
    hdr = {"Authorization": "Bearer " + token, "Accept": ACCEPT}
    raw = _get(f"{base}/manifests/sha256:{digest}", hdr)
    actual = hashlib.sha256(raw).hexdigest()
    if actual != digest:
        raise ValueError(f"{ref}: registry bytes hash to {actual}, "
                         f"pinned {digest}")
    index = json.loads(raw)
    out = {"image": ref.split("@")[0], "digest": "sha256:" + digest,
           "media_type": index.get("mediaType"),
           "platforms": [], "amd64_manifest_digest": None,
           "config_digest": None,
           "verified_by": "sha256 of the fetched manifest bytes == digest",
           "verified_at_utc": datetime.now(timezone.utc).isoformat()}
    manifests = index.get("manifests")
    if manifests:
        for mm in manifests:
            p = mm.get("platform") or {}
            out["platforms"].append(f"{p.get('os')}/{p.get('architecture')}")
            if p.get("architecture") == "amd64" and not p.get("variant"):
                out["amd64_manifest_digest"] = mm["digest"]
        if out["amd64_manifest_digest"]:
            mraw = _get(f"{base}/manifests/{out['amd64_manifest_digest']}", hdr)
            if hashlib.sha256(mraw).hexdigest() != \
                    out["amd64_manifest_digest"].split(":")[1]:
                raise ValueError(f"{ref}: amd64 manifest bytes do not hash "
                                 "to their digest")
            image = json.loads(mraw)
        else:
            image = {}
    else:
        image = index
    cfg = image.get("config") or {}
    if cfg.get("digest"):
        craw = _get(f"{base}/blobs/{cfg['digest']}", hdr)
        if hashlib.sha256(craw).hexdigest() != cfg["digest"].split(":")[1]:
            raise ValueError(f"{ref}: config blob bytes do not hash to "
                             "their digest")
        out["config_digest"] = cfg["digest"]
    return out


def _tokens(cmd: str) -> list[str]:
    """Shell-ish tokens of a healthcheck command: words (quotes removed)
    and the operators && || | ; as separate items."""
    out: list[str] = []
    buf: list[str] = []
    q: str | None = None
    i, n = 0, len(cmd)
    while i < n:
        ch = cmd[i]
        if q == "'":
            if ch == "'":
                q = None
            else:
                buf.append(ch)
        elif q == '"':
            if ch == '"' and cmd[i - 1] != "\\":
                q = None
            else:
                buf.append(ch)
        elif ch in "'\"":
            q = ch
        elif cmd.startswith("&&", i) or cmd.startswith("||", i):
            if buf:
                out.append("".join(buf))
                buf = []
            out.append(cmd[i:i + 2])
            i += 2
            continue
        elif ch in "|;\n":
            if buf:
                out.append("".join(buf))
                buf = []
            out.append(ch)
        elif ch.isspace():
            if buf:
                out.append("".join(buf))
                buf = []
        else:
            buf.append(ch)
        i += 1
    if buf:
        out.append("".join(buf))
    return out


def _words(tokens: list[str]) -> list[str]:
    """The external commands: the word at the start and after every
    operator, skipping env assignments and redirections, builtins out."""
    words: list[str] = []
    expect = True
    for tok in tokens:
        if tok in OPERATORS:
            expect = True
            continue
        if not expect:
            continue
        if ASSIGN_RE.match(tok) or REDIRECT_RE.match(tok):
            continue
        expect = False
        if tok not in BUILTINS:
            words.append(tok)
    return words


def healthcheck_blocks(compose_text: str) -> list[tuple[str, str, str]]:
    """-> [(service, image, block text)]: every healthcheck block with the
    service it belongs to and that service's image ref (comments kept out)."""
    out: list[tuple[str, str, str]] = []
    service = "?"
    image: str | None = None
    in_services = False
    block: list[str] = []
    block_indent = -1

    def flush() -> None:
        if block:
            out.append((service, image or "?",
                        "\n".join(ln for ln in block
                                  if not ln.strip().startswith("#"))))

    for line in compose_text.splitlines():
        if line and not line[0].isspace():          # a top-level key
            in_services = line.startswith("services:")
        m_svc = SERVICE_RE.match(line)
        if m_svc and in_services:
            service = m_svc.group(1)
        m_img = re.match(r"^\s+image:\s*(\S+)", line)
        if m_img:
            image = m_img.group(1)
        indent = len(line) - len(line.lstrip())
        if block and line.strip() and indent <= block_indent:
            flush()
            block = []
        if HEALTHCHECK_RE.match(line):
            block_indent = indent
        if block or HEALTHCHECK_RE.match(line):
            block.append(line)
    flush()
    return out


def interpolation_failures(compose_text: str) -> list[str]:
    """A healthcheck must not depend on compose interpolation: every `$`
    in its block has to be `$$`. An unescaped `$NAME` is replaced before
    the container exists ("" when unset — the probe silently changes); a
    lone `$` is passed through or rejected depending on the compose
    version. Either is a failure naming the service."""
    bad: list[str] = []
    for service, _image, text in healthcheck_blocks(compose_text):
        i = 0
        while (i := text.find("$", i)) >= 0:
            if text.startswith("$$", i):
                i += 2
                continue
            m = VARIABLE_RE.match(text, i)
            what = (f"references the compose variable {m.group(1)!r}, which "
                    "is replaced before the container exists (\"\" when "
                    "unset — run 46209778233)" if m else
                    "carries a lone `$`, which compose versions treat "
                    "differently")
            bad.append(f"{service}: healthcheck {what}; write `$$` for a "
                       "literal `$`")
            i += 1
    return bad


def _compose_interpolate(text: str) -> str:
    """What compose hands to the runtime for an interpolation-clean block:
    `$$` becomes `$`. (A `$NAME` that got here is reported as a failure
    and is substituted the way compose does when unset: "".) Scanned
    left to right, as compose does — `$$status` is a literal `$status`."""
    out: list[str] = []
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch != "$":
            out.append(ch)
            i += 1
            continue
        if text.startswith("$$", i):
            out.append("$")
            i += 2
            continue
        m = VARIABLE_RE.match(text, i)
        if m:
            i = m.end()
        else:
            out.append("$")
            i += 1
    return "".join(out)


def healthcheck_commands(
    compose_text: str,
) -> list[tuple[str, str, str]]:
    """-> [(image ref, form, command)]: the probe as the runtime receives
    it — after compose interpolation and the YAML unescaping of the
    double-quoted string. form is CMD (exec'd directly), CMD-SHELL (run
    through the image's /bin/sh) or ? (not understood: fail-closed)."""
    out: list[tuple[str, str, str]] = []
    for _service, image, text in healthcheck_blocks(compose_text):
        text = _compose_interpolate(text)
        cmd_m, sh_m = CMD_RE.search(text), CMD_SHELL_RE.search(text)
        if cmd_m:
            out.append((image, "CMD", cmd_m.group(1)))
        elif sh_m:
            cmd = sh_m.group(1).replace('\\"', '"').replace("\\\\", "\\")
            out.append((image, "CMD-SHELL", cmd))
        else:
            out.append((image, "?", ""))
    return out


def healthcheck_tools(
    compose_text: str,
) -> list[tuple[str, list[str]]]:
    """-> [(image ref, [tool, ...])]: every EXTERNAL command the probe
    may run, in order of appearance, plus "sh" for a CMD-SHELL probe
    (it is run by the image's /bin/sh); a CMD probe is exec'd directly.

    Every arm of a fallback chain is required, not "one of them": a
    `curl ... || exit 1` probe still needs curl, and an arm the image
    cannot run is a dead arm the author must remove, not a pass. A probe
    whose form is not understood yields ["?"] (fail-closed)."""
    out: list[tuple[str, list[str]]] = []
    for image, form, cmd in healthcheck_commands(compose_text):
        if form == "CMD":
            out.append((image, [posixpath.basename(cmd)]))
        elif form == "CMD-SHELL":
            words = list(dict.fromkeys(_words(_tokens(cmd))))
            out.append((image, ["sh"] + words))
        else:
            out.append((image, ["?"]))
    return out


def probe_tool_failures(compose_text: str, pins: dict) -> list[str]:
    """Every healthcheck must run on tools its image PROVES it ships
    (lab_pins.json: probe_tools = proven present, probe_absent = proven
    absent). Any tool the probe may run that is not proven present is a
    failure naming it; no record at all is a failure, not a pass."""
    recorded = {p["image"] + "@" + p["digest"]: p for p in pins.get("images", [])}
    bad: list[str] = []
    for ref, needed in healthcheck_tools(compose_text):
        pin = recorded.get(ref)
        if pin is None:
            continue  # the pin itself is reported by the pin checks
        proven = pin.get("probe_tools")
        if proven is None:
            bad.append(f"{ref}: no probe_tools record — a healthcheck may "
                       "only use tools proven present in its image")
            continue
        missing = [t for t in needed if proven.get(t) is not True]
        if not missing:
            continue
        absent = list(pin.get("probe_absent") or [])
        for t in missing:
            if t in absent:
                bad.append(f"{ref}: probe needs {t!r}, recorded ABSENT from "
                           f"the image ({pin.get('probe_tools_record', '')})")
        bad.append(f"{ref}: healthcheck needs tools the image does not prove "
                   f"it ships: {missing} (proven: {sorted(proven)}; "
                   f"{pin.get('probe_tools_note', '')})")
    return bad


def main() -> int:
    global COMPOSE, PINS
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--offline", action="store_true")
    ap.add_argument("--compose", help="verify another compose file (e.g. "
                    "the UM-DR-49 one, as evidence); implies no pins file")
    args = ap.parse_args()
    if args.compose:
        COMPOSE = Path(args.compose)
        PINS = Path("/nonexistent-lab_pins.json")
    refs = IMAGE_RE.findall(COMPOSE.read_text())
    if not refs:
        print("FAIL: no image references found in", COMPOSE)
        return 1
    pins = json.loads(PINS.read_text()) if PINS.is_file() else {"images": []}
    recorded = {p["image"] + "@" + p["digest"]: p for p in pins.get("images", [])}
    bad: list[str] = []
    resolved: list[dict] = []
    for ref in refs:
        if not PINNED_RE.match(ref):
            bad.append(f"{ref}: not name@sha256:<64 hex> (a tag or a typed "
                       "value is never a pin)")
            continue
        if args.offline:
            if ref not in recorded:
                bad.append(f"{ref}: not recorded in the pins file "
                           f"{PINS.name} (run --write after verifying it "
                           "against the registry)")
            continue
        try:
            resolved.append(resolve(ref))
        except Exception as exc:  # network/registry: the pin is unproven
            bad.append(f"{ref}: {exc}")
    # a text check, so it runs in every mode: a probe that depends on
    # compose interpolation is not the probe that was written
    probes = 0
    bad.extend(interpolation_failures(COMPOSE.read_text()))
    if bad:
        print(f"lab pins: GATE FAILURE ({len(bad)})")
        for b in bad:
            print("  -", b)
        return 1
    if not args.compose:
        # the pins are right; can each probe actually run inside its image?
        text = COMPOSE.read_text()
        bad = probe_tool_failures(text, pins)
        probes = len(healthcheck_tools(text))
        if bad:
            print(f"lab pins: GATE FAILURE — {len(bad)} healthcheck probe(s) "
                  "need a tool the image does not prove it ships")
            for b in bad:
                print("  -", b)
            return 1
    if args.write:
        # keep the first-verified timestamps and the probe-tool facts of
        # already-recorded pins (facts about this digest, not about today)
        merged = []
        for r in resolved:
            old = recorded.get(r["image"] + "@" + r["digest"]) or {}
            kept = {k: old[k] for k in PROBE_KEYS if k in old}
            merged.append({**r, **kept, "first_verified_at_utc":
                           old.get("first_verified_at_utc")
                           or r["verified_at_utc"]})
        pins = {
            "schema": "webpent.lab-pins.v1",
            "compose": "deploy/umdr49/docker-compose.yml",
            "note": (
                "Every image below was resolved in its registry and the "
                "sha256 of the FETCHED manifest bytes equals the pin "
                "(scripts/umdr53_verify_lab_pins.py --write). A value "
                "that was never resolved is not a pin. probe_tools names "
                "the tools a healthcheck may use — each PROVEN present in "
                "this digest (probe_tools_note says how); probe_absent "
                "names tools PROVEN absent."),
            "images": merged,
        }
        PINS.write_text(json.dumps(pins, indent=2) + "\n")
        print(f"lab pins: wrote {PINS.name} ({len(merged)} byte-verified)")
        return 0
    print(f"lab pins: PASS ({len(refs)} references "
          f"{'match the recorded pins' if args.offline else 'byte-verified'}"
          f"; {probes} healthcheck probes run on tools proven in their images "
          "and reach the shell as written (no compose variable)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
