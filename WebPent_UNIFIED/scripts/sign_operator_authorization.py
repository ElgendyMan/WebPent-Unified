#!/usr/bin/env python3
"""UM-DR-58 P0-2 — the operator's authorization signing flow.

Reads an UNSIGNED authorization manifest (the core: schema, engagement_id,
operator_id, entries — no attestation), computes the canonical core digest,
signs it with the operator's Ed25519 seed, and writes the SIGNED manifest
(the attestation block appended) to stdout or --out.

The seed NEVER appears on the command line (shell history is a secret
sink): it is read from WEBPENT_AUTHORIZATION_SEED_B64. The public key is
printed so the operator can configure WEBPENT_AUTHORIZATION_PUBKEY_B64.

usage:
  WEBPENT_AUTHORIZATION_SEED_B64=<b64> python scripts/sign_operator_authorization.py \
      authorization.unsigned.json --key-id operator-key-1 [--out authorization.json]
"""
from __future__ import annotations

import argparse
import base64
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from webpent.shared.operator_authorization import (  # noqa: E402
    authorization_core,
    parse_operator_authorization,
)
from webpent.utils.audit_keys import canonical_digest  # noqa: E402

SEED_ENV = "WEBPENT_AUTHORIZATION_SEED_B64"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("manifest", help="the UNSIGNED manifest JSON file")
    parser.add_argument("--key-id", default="operator-key-1",
                        help="the id written into the attestation")
    parser.add_argument("--out", default=None,
                        help="write the signed manifest here (default: stdout)")
    args = parser.parse_args()

    import os

    seed_b64 = os.environ.get(SEED_ENV, "").strip()
    if not seed_b64:
        print(f"ABORT: {SEED_ENV} is not set — the seed never goes on the "
              "command line", file=sys.stderr)
        return 2

    manifest = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
    if "attestation" in manifest:
        print("ABORT: the manifest already carries an attestation — sign the "
              "unsigned core only (edit the entries, then re-sign)",
              file=sys.stderr)
        return 3

    # the unsigned manifest must already parse (fail-closed before signing)
    probe = dict(manifest)
    probe["attestation"] = {
        "algorithm": "ed25519",
        "key_id": args.key_id,
        "manifest_digest": canonical_digest(authorization_core(manifest)),
        "signature": base64.b64encode(b"\x00" * 64).decode("ascii"),
    }
    parse_operator_authorization(probe)

    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    try:
        private = Ed25519PrivateKey.from_private_bytes(
            base64.b64decode(seed_b64, validate=True))
    except (ValueError, TypeError) as exc:
        print(f"ABORT: {SEED_ENV} is not a 32-byte base64 Ed25519 seed "
              f"({exc})", file=sys.stderr)
        return 4

    digest = canonical_digest(authorization_core(manifest))
    signature = private.sign(digest.encode("utf-8"))
    manifest["attestation"] = {
        "algorithm": "ed25519",
        "key_id": args.key_id,
        "manifest_digest": digest,
        "signature": base64.b64encode(signature).decode("ascii"),
    }
    signed = json.dumps(manifest, indent=2, ensure_ascii=False) + "\n"
    if args.out:
        Path(args.out).write_text(signed, encoding="utf-8")
    else:
        sys.stdout.write(signed)

    public = base64.b64encode(private.public_key().public_bytes_raw()).decode("ascii")
    print(
        f"OK: signed {len(manifest['entries'])} entr(y/ies) for "
        f"{manifest['engagement_id']!r} (digest {digest[:19]}…)\n"
        f"public key ({digest[:12]}): {public}\n"
        f"configure: {args.out or '<stdout>'} -> "
        f"WEBPENT_AUTHORIZATION_MANIFEST; the key above -> "
        f"WEBPENT_AUTHORIZATION_PUBKEY_B64",
        file=sys.stderr)
    del private, signature  # the seed material never outlives this frame
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
