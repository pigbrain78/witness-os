"""Who watches the witness: drift detection over verdict history.

Design section 6, mitigation 2: the same degradation detection that
watches drift rates watches Witness OS's own verdict history. A
sudden change in approve rate, or a run of unknowns, is flagged for
a human. This is a detector, not a score — it reports a flag and a
reason, never a single "trust score".
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import List


@dataclass
class DriftReport:
    flagged: bool
    reason: str
    total: int
    approve_rate_first_half: float
    approve_rate_second_half: float
    unknown_streak: int

    def to_dict(self) -> dict:
        return {
            "flagged": self.flagged,
            "reason": self.reason,
            "total": self.total,
            "approve_rate_first_half": self.approve_rate_first_half,
            "approve_rate_second_half": self.approve_rate_second_half,
            "unknown_streak": self.unknown_streak,
        }


def _rate(verdicts: List[str]) -> float:
    if not verdicts:
        return 0.0
    return sum(1 for v in verdicts if v == "approve") / len(verdicts)


def detect_drift(verdicts: List[str], min_history: int = 10) -> DriftReport:
    """Flag degradation in a verdict history.

    Needs at least min_history verdicts; fewer is "insufficient
    history", not a clean bill. Flags when the approve rate falls
    by >= 0.5 between halves, or the trailing unknown streak
    reaches >= 5.
    """
    total = len(verdicts)
    streak = 0
    for v in reversed(verdicts):
        if v == "unknown":
            streak += 1
        else:
            break
    if total < min_history:
        return DriftReport(
            flagged=False,
            reason=f"insufficient history: {total} verdicts, need {min_history}",
            total=total,
            approve_rate_first_half=_rate(verdicts[: total // 2]),
            approve_rate_second_half=_rate(verdicts[total // 2:]),
            unknown_streak=streak,
        )
    half = total // 2
    first = _rate(verdicts[:half])
    second = _rate(verdicts[half:])
    if first - second >= 0.5:
        return DriftReport(
            flagged=True,
            reason=f"approve rate fell from {first:.2f} to {second:.2f} with no code change",
            total=total,
            approve_rate_first_half=first,
            approve_rate_second_half=second,
            unknown_streak=streak,
        )
    if streak >= 5:
        return DriftReport(
            flagged=True,
            reason=f"trailing unknown streak of {streak} verdicts",
            total=total,
            approve_rate_first_half=first,
            approve_rate_second_half=second,
            unknown_streak=streak,
        )
    return DriftReport(
        flagged=False,
        reason="no drift detected",
        total=total,
        approve_rate_first_half=first,
        approve_rate_second_half=second,
        unknown_streak=streak,
    )
