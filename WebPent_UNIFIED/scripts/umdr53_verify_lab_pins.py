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
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
COMPOSE = REPO / "deploy" / "umdr49" / "docker-compose.yml"
PINS = REPO / "deploy" / "umdr49" / "lab_pins.json"

IMAGE_RE = re.compile(r"^\s*image:\s*(\S+)", re.MULTILINE)
PINNED_RE = re.compile(r"^[a-z0-9.\-]+(?:/[a-z0-9._\-]+)+@sha256:([0-9a-f]{64})$")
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
    if bad:
        print(f"lab pins: GATE FAILURE ({len(bad)})")
        for b in bad:
            print("  -", b)
        return 1
    if args.write:
        # keep the first-verified timestamps of already-recorded pins
        merged = []
        for r in resolved:
            old = recorded.get(r["image"] + "@" + r["digest"])
            merged.append({**r, "first_verified_at_utc": (
                old or r).get("first_verified_at_utc")
                or r["verified_at_utc"]})
        pins = {
            "schema": "webpent.lab-pins.v1",
            "compose": "deploy/umdr49/docker-compose.yml",
            "note": (
                "Every image below was resolved in its registry and the "
                "sha256 of the FETCHED manifest bytes equals the pin "
                "(scripts/umdr53_verify_lab_pins.py --write). A value "
                "that was never resolved is not a pin."),
            "images": merged,
        }
        PINS.write_text(json.dumps(pins, indent=2) + "\n")
        print(f"lab pins: wrote {PINS.name} ({len(merged)} byte-verified)")
        return 0
    print(f"lab pins: PASS ({len(refs)} references "
          f"{'match the recorded pins' if args.offline else 'byte-verified'}"
          ")")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
