"""Verdict: the schema (design section 5) and the decision rules.

Schema (exact):
{
  "verdict": "approve | deny | unknown",
  "claim": {"artifact": "<sha-256>", "claimed": {...}},
  "observed": {...},
  "evidence": ["<runner output excerpt, with command and exit code>"],
  "mismatches": ["<field>: claimed X, observed Y"],
  "blind_spots": ["<what this check could not see>"],
  "checked_at": "<iso-8601>",
  "checker": "witness-os v1"
}

Rules, mirroring PresenceGuard:
- approve requires every claimed number to have an observed match.
  One unobserved field downgrades the whole verdict to unknown,
  never to a partial approve.
- deny requires a named mismatch (claimed X, observed Y), not a
  feeling. A deny names the field.
- unknown is the default whenever the run could not complete, the
  output could not be parsed, or the claim is about something
  unobservable. Unknown is a finding, not a failure.
- Every verdict names its blind spots. A clean verdict says
  "no violation found" and lists what it could not see — never
  "proven safe".

Precedence (pinned by test): a proven mismatch beats an unobserved
field. A claim that is false on one field is a deny even if another
field could not be observed; the unobserved field is named in the
blind spots. Without any mismatch, an unobserved field is unknown.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from witness import __checker__

# Blind spots that apply to every verdict: what this kind of check
# can never see. A verdict that lists none of these is lying.
BASE_BLIND_SPOTS = [
    "did not inspect the test code for correctness — a passing suite can still test the wrong thing",
    "did not verify the claimed author's identity — the author is claimed, not proven",
    "only the claimed numbers were checked; unclaimed properties were not examined",
]


def _field_label(name: str) -> str:
    return name.replace("_", " ")


def format_mismatch(name: str, claimed: Any, observed: Any) -> str:
    return f"{_field_label(name)}: claimed {claimed}, observed {observed}"


def compare(claimed: Dict[str, Any], observed: Dict[str, Any]) -> Tuple[List[str], List[str]]:
    """Compare claimed vs observed, field by field.

    Returns (mismatches, unobserved): mismatches are formatted
    "field: claimed X, observed Y" strings; unobserved are claimed
    fields with no observed value at all.
    """
    mismatches: List[str] = []
    unobserved: List[str] = []
    for name, want in claimed.items():
        if name not in observed:
            unobserved.append(name)
        elif observed[name] != want:
            mismatches.append(format_mismatch(name, want, observed[name]))
    return mismatches, unobserved


@dataclass
class Verdict:
    verdict: str  # approve | deny | unknown
    claim: Dict[str, Any]
    observed: Dict[str, Any]
    evidence: List[str] = field(default_factory=list)
    mismatches: List[str] = field(default_factory=list)
    blind_spots: List[str] = field(default_factory=list)
    checked_at: str = ""
    checker: str = __checker__

    def __post_init__(self) -> None:
        if self.verdict not in ("approve", "deny", "unknown"):
            raise ValueError(f"invalid verdict: {self.verdict!r}")
        if self.verdict == "deny" and not self.mismatches:
            raise ValueError("a deny verdict requires a named mismatch")
        if not self.blind_spots:
            raise ValueError("every verdict must name its blind spots")
        if not self.checked_at:
            self.checked_at = datetime.now(timezone.utc).isoformat()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "verdict": self.verdict,
            "claim": self.claim,
            "observed": self.observed,
            "evidence": list(self.evidence),
            "mismatches": list(self.mismatches),
            "blind_spots": list(self.blind_spots),
            "checked_at": self.checked_at,
            "checker": self.checker,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, sort_keys=True)


def build_verdict(
    *,
    artifact_sha256: str,
    claimed: Dict[str, Any],
    observed: Dict[str, Any],
    evidence: Optional[List[str]] = None,
    mismatches: Optional[List[str]] = None,
    blind_spots: Optional[List[str]] = None,
    unobserved: Optional[List[str]] = None,
    run_failed: bool = False,
    run_reason: str = "",
) -> Verdict:
    """Decide a verdict from a comparison.

    run_failed=True (runner missing, timeout, unparseable output)
    forces unknown: the claim could not be checked at all.
    """
    mismatches = list(mismatches or [])
    spots = list(BASE_BLIND_SPOTS)
    if blind_spots:
        spots.extend(blind_spots)
    if unobserved:
        spots.append(
            "could not observe: " + ", ".join(_field_label(n) for n in unobserved)
            + " — reported as unknown, never assumed"
        )
    if run_failed:
        spots.append(f"the check itself could not complete: {run_reason}")
        decision = "unknown"
    elif mismatches:
        decision = "deny"
    elif unobserved:
        decision = "unknown"
    else:
        decision = "approve"
    return Verdict(
        verdict=decision,
        claim={"artifact": artifact_sha256, "claimed": dict(claimed)},
        observed=dict(observed),
        evidence=list(evidence or []),
        mismatches=mismatches,
        blind_spots=spots,
    )


def render_report(verdict: Verdict, *, artifact_path: str = "", provenance: Optional[Dict[str, Any]] = None) -> str:
    """Human-readable report: the verdict, the evidence, the blind spots."""
    lines = [
        f"WITNESS-OS v1 — verdict: {verdict.verdict.upper()}",
        f"artifact: {artifact_path or verdict.claim.get('artifact', '')}",
        f"artifact sha-256: {verdict.claim.get('artifact', '')}",
    ]
    if provenance:
        lines.append(
            f"claimed author: {provenance.get('author') or '(none)'} "
            "(claimed, not proven)"
        )
        if provenance.get("arrived_at"):
            lines.append(
                f"claim arrived: {provenance.get('arrived_at', '')} "
                f"from {provenance.get('source', '')}"
            )
        checkout = provenance.get("checkout")
        if checkout:
            mode_line = f"run mode: {checkout.get('mode')}"
            if checkout.get("head"):
                mode_line += f" (head {str(checkout['head'])[:12]}…)"
            if checkout.get("path"):
                mode_line += f", path {checkout['path']}"
            lines.append(mode_line)
    lines.append(f"checked at: {verdict.checked_at}")
    if verdict.observed:
        obs = ", ".join(f"{k}={v}" for k, v in verdict.observed.items())
        lines.append(f"observed: {obs}")
    if verdict.mismatches:
        lines.append("mismatches:")
        lines.extend(f"  - {m}" for m in verdict.mismatches)
    if verdict.verdict == "approve":
        lines.append("no violation found in the claimed numbers.")
    lines.append("blind spots:")
    lines.extend(f"  - {b}" for b in verdict.blind_spots)
    if verdict.evidence:
        lines.append("evidence:")
        lines.extend(f"  {e}" for e in verdict.evidence)
    return "\n".join(lines)
