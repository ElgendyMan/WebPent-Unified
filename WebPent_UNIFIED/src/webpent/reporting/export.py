"""UM-DR-57 (W4, E3) — the human-approved export with DEFAULT
redaction, and the evidence pack with per-file hashes.

Section 18 (the owner's fixed deferral): NO external sending, ever —
these functions produce FILES only, and the export itself is NOT an
approval: the human decides, outside this system, what happens to the
files. Redaction is the DEFAULT, not an option: every text field is
passed through ``webpent.models.evidence.redact_sensitive`` before any
format renders it, so a token, a cookie value or PII riding in the
evidence text is masked in the Markdown, the HTML and the JSON alike.

The evidence pack pairs the exported report with its evidence files:
a manifest (JSON) listing every file with its SHA-256 and size, so the
receiving human can verify nothing was altered in transit.
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

from webpent.models.evidence import redact_sensitive
from webpent.reporting.bounty_report import BountyReport

__all__ = [
    "export_markdown",
    "export_html",
    "export_json",
    "build_evidence_pack",
    "EXPORT_IS_NOT_APPROVAL",
]

#: named in every export, verbatim — section 18's deferral
EXPORT_IS_NOT_APPROVAL = (
    "this export is a file on disk, produced with default redaction; it "
    "is NOT an approval and nothing was sent anywhere — the human alone "
    "decides what happens next (section 18)")


#: the additive redaction layer (W4/E3): the shared ``redact_sensitive``
#: covers secret-shaped VALUES and sensitive KEYS, but a session cookie
#: riding in free text as ``NAME=value`` survives it — the export adds
#: the cookie-value shape (any *SESSIONID/TOKEN/SECRET/PASSWORD name)
#: and long bearer-style tokens on top, so the default redaction holds
#: for the shapes a bounty report actually carries
_COOKIE_SHAPE = re.compile(
    r"(?i)\b([A-Za-z0-9_-]*(?:SESSIONID|TOKEN|SECRET|PASSWORD|API[_-]?KEY)"
    r"[A-Za-z0-9_-]*)=([^;\s\"'<>]+)")
_BEARER_SHAPE = re.compile(
    r"(?i)\b(bearer|basic)\s+([A-Za-z0-9._+/=-]{16,})")


def _redact(text: str) -> str:
    clean, _ = redact_sensitive(str(text))
    clean = _COOKIE_SHAPE.sub(r"\1=[REDACTED]", str(clean))
    return _BEARER_SHAPE.sub(r"\1 [REDACTED]", clean)


def _payload(report: BountyReport) -> dict[str, Any]:
    """The report's fields, redacted by default before any format."""
    fields = {
        name: _redact(getattr(report, name))
        for name in (
            "title", "type_root_cause", "affected_asset",
            "preconditions", "identity_role", "steps_to_reproduce",
            "expected_vs_actual", "baseline_negative_control",
            "evidence_references", "impact", "severity", "remediation",
            "limitations_unknowns", "replay_status",
            "bundle_id", "engagement_id",
        )}
    fields["bundle_seal_digest"] = report.bundle_seal_digest
    fields["export_note"] = EXPORT_IS_NOT_APPROVAL
    return fields


def export_markdown(report: BountyReport, path: Path) -> Path:
    """Write the redacted report as Markdown (the submission shape)."""
    body = report.to_markdown()
    text = _redact(body) + (
        "\n---\n\n> " + EXPORT_IS_NOT_APPROVAL + "\n")
    path = Path(path)
    path.write_text(text, encoding="utf-8")
    return path


def export_html(report: BountyReport, path: Path) -> Path:
    """Write the redacted report as a minimal standalone HTML page."""
    data = _payload(report)
    def esc(s: str) -> str:
        return (str(s).replace("&", "&amp;").replace("<", "&lt;")
                .replace(">", "&gt;"))
    rows = "\n".join(
        f"  <dt>{esc(k)}</dt><dd>{esc(v)}</dd>" for k, v in data.items())
    html = (
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n"
        "<meta charset=\"utf-8\">\n"
        "<meta name=\"viewport\" content=\"width=device-width, "
        "initial-scale=1\">\n"
        f"<title>{esc(data['title'])}</title>\n"
        "<style>body{font-family:sans-serif;margin:2rem auto;"
        "max-width:46rem;padding:0 1rem}dt{font-weight:bold;"
        "margin-top:1rem}dd{margin:0 0 0 1rem;white-space:pre-wrap}"
        "footer{margin-top:2rem;color:#666;font-size:0.85rem}"
        "</style>\n</head>\n<body>\n<h1>"
        f"{esc(data['title'])}</h1>\n<dl>\n{rows}\n</dl>\n"
        f"<footer>{esc(EXPORT_IS_NOT_APPROVAL)}</footer>\n"
        "</body>\n</html>\n")
    path = Path(path)
    path.write_text(html, encoding="utf-8")
    return path


def export_json(report: BountyReport, path: Path) -> Path:
    """Write the redacted report as JSON (the machine-readable shape)."""
    path = Path(path)
    path.write_text(
        json.dumps(_payload(report), indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8")
    return path


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def build_evidence_pack(
    files: list[Path], out_dir: Path,
    pack_name: str = "evidence_pack",
) -> Path:
    """Build the evidence pack: every file + a manifest of SHA-256s.

    The manifest records each file's relative name, byte size and
    SHA-256 digest, plus the export-is-not-approval note; the pack is
    what a human reviews alongside the exported report.
    """
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    entries = []
    for source in files:
        source = Path(source)
        target = out_dir / source.name
        target.write_bytes(source.read_bytes())
        entries.append({
            "file": source.name,
            "bytes": source.stat().st_size,
            "sha256": _sha256_file(target),
        })
    manifest = {
        "pack": pack_name,
        "file_count": len(entries),
        "files": entries,
        "note": EXPORT_IS_NOT_APPROVAL,
    }
    manifest_path = out_dir / f"{pack_name}_manifest.json"
    manifest_path.write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8")
    return manifest_path
