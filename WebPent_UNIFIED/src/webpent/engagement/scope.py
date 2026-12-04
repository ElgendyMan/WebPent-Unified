"""UM-DR-57 (W4, E1) — the declared engagement profile and its sealed
Scope Manifest: the legal boundary every launch reads BEFORE running.

The owner's closing directive authorizes exactly this engagement:
type Lab, authorization source = the lab owner, the ten inherited
laws + section 18 as the recorded ROE, the three pinned lab surfaces
as the in-scope assets, everything else out of scope, and the
measured budgets (G7's request law, the permitted risk, compute
isolation). The manifest is SEALED (SHA-256 over its canonical JSON);
a launch that cannot verify the seal does not run at all, and a
target outside the manifest's scope is refused by name
(``ScopeViolation``) — fail-closed, the window's own law.

This module is pure data and sealing logic: no file I/O, no network,
no secrets (the lab's public coordinates only; session values never
pass through it).
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from urllib.parse import urlsplit

__all__ = [
    "EngagementProfile",
    "ScopeManifest",
    "ScopeViolation",
    "require_in_scope",
    "UMDR57_LAB_PROFILE",
]

#: the recorded rules of engagement: the window's ten inherited laws
#: (summary lines) + the two section-18 deferrals the owner fixed
ROE = (
    "CausalGuard alone holds confirmation authority; tools adjudicate "
    "candidates and their raw output is recorded verbatim in both shapes",
    "the push ritual gates every push to main; the frozen manifest is "
    "verified byte-for-byte",
    "zero-knowledge CLEAN is mandatory in every window: 24 forbidden "
    "literals across the tree; identity data is runtime-only",
    "the battery is mandatory on every campaign-path change: one battery "
    "per tree, its run id read from the API, nothing else runs in the "
    "tree while it does",
    "L20 for the scheduled wave: state is read at the moment of asking",
    "L3/L16/L18: commit inside the same turn as the green; df -h before "
    "every full suite",
    "L19: every tracked raw log enters with its evidence_allowlist entry "
    "in the same commit",
    "no test weakening, no ground-truth changes after seeing results, no "
    "manual numbers, no allowlist widening",
    "honest vocabulary only: VERIFIED / PARTIAL / BLOCKED / NOT_VERIFIED "
    "/ DEFERRED — every verdict with its evidence",
    "reuse before creation; every frozen-file touch is a declared thaw "
    "with re-pin, DR-009 regen and digest re-bind (protocol 53)",
    "no auto-submission to any bug-bounty platform (section 18): the "
    "export is human-approved only",
    "no MCP and no independent benchmark (section 18): deferred by the "
    "owner's decision",
)

#: the three pinned lab surfaces (the batteries' own coordinates)
IN_SCOPE_ASSETS = (
    "http://127.0.0.1:3000",   # juice-shop (the pinned image)
    "http://127.0.0.1:8080",   # WebGoat (the pinned image)
    "http://127.0.0.1:80",     # DVWA (the pinned image)
)


@dataclass(frozen=True)
class EngagementProfile:
    """The declared engagement — the owner's authorization, verbatim."""

    engagement_id: str = "umdr57-lab-closing"
    engagement_type: str = "Lab"
    authorization_source: str = "lab owner"
    authorization_reference: str = (
        "UM-DR-57 closing directive (2026-12-03): four atomic windows "
        "W1->W4 authorized in one owner decision, the final verdict "
        "written either way")
    rules_of_engagement: tuple[str, ...] = ROE
    in_scope_assets: tuple[str, ...] = IN_SCOPE_ASSETS
    out_of_scope_note: str = (
        "everything not listed in in_scope_assets — the manifest is "
        "allow-list only")
    request_budget: int = 300          # G7: requests_used = outbound, metered
    risk_budget: int = 8               # the permitted-risk budget (step units)
    compute_isolation: bool = True     # compute_isolation_violations = 0


class ScopeViolation(Exception):  # noqa: N818 — the declared contract name (register W4/E1)
    """A launch outside the manifest's declared scope — refused by name."""


@dataclass(frozen=True)
class ScopeManifest:
    """The sealed, canonical projection of an EngagementProfile.

    The seal is SHA-256 over the manifest's canonical JSON (sorted keys,
    no whitespace) EXCLUDING the seal digest itself; ``verify_seal``
    recomputes it, and a manifest whose seal does not verify is not a
    manifest — launches refuse it before reading anything else.
    """

    engagement_id: str
    engagement_type: str
    authorization_source: str
    authorization_reference: str
    rules_of_engagement: tuple[str, ...]
    in_scope_assets: tuple[str, ...]
    out_of_scope_note: str
    request_budget: int
    risk_budget: int
    compute_isolation: bool
    seal_digest: str = ""

    # -- the seal -----------------------------------------------------

    def _canonical(self) -> str:
        payload = {
            "engagement_id": self.engagement_id,
            "engagement_type": self.engagement_type,
            "authorization_source": self.authorization_source,
            "authorization_reference": self.authorization_reference,
            "rules_of_engagement": list(self.rules_of_engagement),
            "in_scope_assets": list(self.in_scope_assets),
            "out_of_scope_note": self.out_of_scope_note,
            "request_budget": self.request_budget,
            "risk_budget": self.risk_budget,
            "compute_isolation": self.compute_isolation,
        }
        return json.dumps(payload, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=False)

    @classmethod
    def seal(cls, profile: EngagementProfile) -> ScopeManifest:
        """Project the profile and seal it (SHA-256 over canonical JSON)."""
        manifest = cls(
            engagement_id=profile.engagement_id,
            engagement_type=profile.engagement_type,
            authorization_source=profile.authorization_source,
            authorization_reference=profile.authorization_reference,
            rules_of_engagement=tuple(profile.rules_of_engagement),
            in_scope_assets=tuple(profile.in_scope_assets),
            out_of_scope_note=profile.out_of_scope_note,
            request_budget=profile.request_budget,
            risk_budget=profile.risk_budget,
            compute_isolation=profile.compute_isolation,
        )
        digest = hashlib.sha256(
            manifest._canonical().encode("utf-8")).hexdigest()
        return cls(**{**manifest.__dict__, "seal_digest": digest})

    def verify_seal(self) -> bool:
        if not self.seal_digest:
            return False
        expected = hashlib.sha256(
            self._canonical().encode("utf-8")).hexdigest()
        return expected == self.seal_digest

    # -- the scope guard ----------------------------------------------

    def target_in_scope(self, target: str) -> bool:
        """True when the target's scheme+netloc is an in-scope asset.

        Host matching by netloc (host:port, port 80 implicit for bare
        hosts), so a path deep inside a lab is still that lab — and a
        different port on the same host is NOT (the pinned images own
        their ports).
        """
        try:
            parts = urlsplit(str(target))
        except ValueError:
            return False
        if not parts.netloc:
            return False
        target_netloc = parts.netloc.lower()
        target_host = target_netloc.split("@")[-1]
        for asset in self.in_scope_assets:
            asset_netloc = urlsplit(str(asset)).netloc.lower()
            asset_host, _, asset_port = asset_netloc.partition(":")
            t_host, _, t_port = target_host.partition(":")
            default = "80" if parts.scheme == "http" else (
                "443" if parts.scheme == "https" else "")
            if t_host != asset_host:
                continue
            if (t_port or default) == (asset_port or default):
                return True
        return False


def require_in_scope(target: str, manifest: ScopeManifest) -> None:
    """The launch guard: the safe transport calls this BEFORE launching.

    Fail-closed twice: an unsealed manifest is not a manifest
    (``ScopeViolation`` naming the seal), and an out-of-scope target is
    refused by name with the manifest's out-of-scope note.
    """
    if not manifest.verify_seal():
        raise ScopeViolation(
            f"target {target!r} refused: the scope manifest "
            f"{manifest.engagement_id!r} seal does NOT verify — a "
            "manifest that cannot prove its own integrity authorizes "
            "nothing")
    if not manifest.target_in_scope(target):
        raise ScopeViolation(
            f"target {target!r} is OUT OF SCOPE for engagement "
            f"{manifest.engagement_id!r} — {manifest.out_of_scope_note}")


#: the window's own declared profile (the lab coordinates are public)
UMDR57_LAB_PROFILE = EngagementProfile()
