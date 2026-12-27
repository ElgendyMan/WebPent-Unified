#!/usr/bin/env python3
"""UM-DR-70 close — identity-material scan of the battery job logs.

Reads the job logs already downloaded (public run logs, secret-masked by
GitHub) and reports, per log, the count of lines that mention identity material
in a way that would violate the record law. Values are never printed: only the
label and a count.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

PATTERNS = {
    "password_like_assignment": re.compile(r"(?i)\b(password|passwd|pwd)\s*[:=]\s*\S+"),
    "identity_file_path": re.compile(
        r"(?i)(authorized_identity_file|WEBPENT_AUTHORIZED_IDENTITY_FILE)\s*[:=]\s*\S+"
    ),
    "session_cookie_value": re.compile(r"(?i)\b(cookie|session(id)?)\s*[:=]\s*[A-Za-z0-9_\-]{8,}"),
    "bearer_token_value": re.compile(
        r"(?i)\b(authorization|bearer|token)\s*[:=]\s*[A-Za-z0-9_\-.]{8,}"
    ),
    "jwt": re.compile(r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"),
    "github_pat": re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
}

MASK = re.compile(r"\*\*\*")


def scan(path: Path) -> dict:
    counts = dict.fromkeys(PATTERNS, 0)
    masked = 0
    lines = path.read_text(errors="replace").splitlines()
    for line in lines:
        if MASK.search(line):
            masked += 1
        for name, pat in PATTERNS.items():
            if pat.search(line):
                counts[name] += 1
    return {"file": path.name, "lines": len(lines), "masked_marker_lines": masked, "counts": counts}


def main(argv: list[str]) -> int:
    for arg in argv:
        p = Path(arg)
        if not p.exists():
            print("MISSING", p)
            continue
        r = scan(p)
        print(f"{p.name} lines={r['lines']} masked={r['masked_marker_lines']}")
        for k, v in r["counts"].items():
            print(f"   {k:<28} {v}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
