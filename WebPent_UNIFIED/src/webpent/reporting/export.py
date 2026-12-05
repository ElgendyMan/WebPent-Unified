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
from typing import TYPE_CHECKING, Any

from webpent.models.evidence import redact_sensitive
from webpent.reporting.bounty_report import BountyReport

if TYPE_CHECKING:
    from webpent.reporting.proof_trust import TrustedReport

__all__ = [
    "export_markdown",
    "export_html",
    "export_json",
    "build_evidence_pack",
    "trust_block",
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


def trust_block(trust: TrustedReport) -> dict[str, Any]:
    """The measured trust facts of a gate-built report (UM-DR-58, P0-1).

    Readiness, the reasons that hold it back, the claim's content digest,
    the trust label of the authenticity key and the detached Ed25519
    attestation travel WITH the exported report, so the receiving human
    sees what the gate measured instead of taking "proven" on trust.
    The block holds digests, labels, a signature and a PUBLIC key only.
    """
    attestation = dict(trust.attestation) if trust.attestation else None
    return {
        "gate": "webpent.reporting.proof_trust.build_trusted_report",
        "readiness": trust.readiness,
        "reasons": list(trust.reasons),
        "checks": dict(trust.checks),
        "claim_digest": trust.claim_digest,
        "authenticity_key_source": trust.key_source,
        "validator_decision": trust.validator_decision,
        "attestation": attestation,
    }


def _trust_lines(trust: TrustedReport) -> str:
    block = trust_block(trust)
    attestation = block["attestation"] or {}
    if attestation:
        attested = (
            f"Ed25519, key `{attestation.get('key_id')}`, binding digest "
            f"`{attestation.get('binding_digest')}` — verify against the "
            "PUBLISHED public key, never against a key shipped with the report")
    else:
        attested = "not signed (no report-signing key configured)"
    held = f" — held back by: {', '.join(block['reasons'])}" if block["reasons"] else ""
    lines = [
        "## Trust (measured by the proof gate, UM-DR-58)",
        f"- **Readiness:** `{block['readiness']}`{held}",
        f"- **Claim digest:** `{block['claim_digest']}`",
        f"- **Authenticity key:** `{block['authenticity_key_source']}`",
        f"- **Class-validator decision:** `{block['validator_decision']}`",
        f"- **Attestation:** {attested}",
        "- **Checks:** "
        + ", ".join(f"{name}={'pass' if passed else 'absent'}"
                    for name, passed in block["checks"].items()),
    ]
    if attestation:
        # the detached attestation itself, so a reader of the Markdown alone
        # can verify it against the published public key
        lines += [
            "",
            "Attestation (verify the signature against the PUBLISHED public key;",
            "the public key printed here is informational):",
            "",
            "```json",
            json.dumps(attestation, indent=2, sort_keys=True),
            "```",
        ]
    return "\n".join(lines)


def _payload(
    report: BountyReport, trust: TrustedReport | None = None,
) -> dict[str, Any]:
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
    if trust is not None:
        fields["trust"] = trust_block(trust)
    return fields


def export_markdown(
    report: BountyReport, path: Path, trust: TrustedReport | None = None,
) -> Path:
    """Write the redacted report as Markdown (the submission shape)."""
    body = _redact(report.to_markdown())
    if trust is not None:
        # the trust block is digests, labels, a signature and a public key
        # by construction — appended after redaction so the attestation an
        # outside party must verify survives byte-for-byte
        body += "\n" + _trust_lines(trust) + "\n"
    text = body + "\n---\n\n> " + EXPORT_IS_NOT_APPROVAL + "\n"
    path = Path(path)
    path.write_text(text, encoding="utf-8")
    return path


def export_html(
    report: BountyReport, path: Path, trust: TrustedReport | None = None,
) -> Path:
    """Write the redacted report as a minimal standalone HTML page."""
    data = _payload(report, trust)

    def esc(s: str) -> str:
        return (str(s).replace("&", "&amp;").replace("<", "&lt;")
                .replace(">", "&gt;"))

    def cell(value: Any) -> str:
        if isinstance(value, dict):
            return esc(json.dumps(value, indent=2, ensure_ascii=False))
        return esc(value)

    rows = "\n".join(
        f"  <dt>{esc(k)}</dt><dd><pre>{cell(v)}</pre></dd>" for k, v in data.items())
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


def export_json(
    report: BountyReport, path: Path, trust: TrustedReport | None = None,
) -> Path:
    """Write the redacted report as JSON (the machine-readable shape)."""
    path = Path(path)
    path.write_text(
        json.dumps(_payload(report, trust), indent=2, ensure_ascii=False) + "\n",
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
