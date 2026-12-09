"""Re-deriver: parse OBSERVED output only, never the artifact's summary.

Fail closed: if no summary lines parse at all, raise
UnparseableOutput and refuse to write any summary — the precedent is
the governance-suite parser fix (DESIGN.md section 7, scenario 5):
the buggy generator read zero of everything and still wrote
PRODUCTION_COMPATIBLE. Witness OS never does that.

Accepted summary formats (the parser fix precedent: read BOTH):
- node / tsx --test: "# tests N" AND "ℹ tests N" (also pass/fail/skip)
- pytest: the summary line, e.g. "4 passed in 0.12s" or
  "1 failed, 45 passed, 2 skipped in 0.50s" (with or without the
  "=====" decoration — pytest -q prints it undecorated).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, Optional


class UnparseableOutput(Exception):
    """No summary lines could be parsed from the observed output."""


@dataclass
class TestSummary:
    tests: int
    passed: int
    failed: int
    skipped: int
    errors: int = 0

    def to_dict(self) -> Dict[str, int]:
        return {
            "tests": self.tests,
            "passed": self.passed,
            "failed": self.failed,
            "skipped": self.skipped,
            "errors": self.errors,
        }


# node / tsx --test summary lines, TAP-style "#" and tsx "ℹ" alike.
# Labels vary: node prints "pass"/"fail"/"skipped", tsx prints the
# same; accept both "pass" and "passed", "skip" and "skipped".
_NODE_LINE = re.compile(r"^(?:#|ℹ)\s+(tests|pass|passed|fail|failed|skip|skipped|cancelled)\s+(\d+)\s*$", re.M)
_NODE_LABEL = {"pass": "pass", "passed": "pass", "fail": "fail", "failed": "fail", "skip": "skip", "skipped": "skip"}
# pytest summary line: "46 passed, 2 skipped in 0.42s" (also
# "1 failed, 45 passed in 0.50s"). The leading line may be wrapped in
# "=====" in normal mode and bare in -q mode.
_PYTEST_COUNTS = re.compile(r"(\d+)\s+(passed|failed|skipped|error)\b")
_PYTEST_LINE = re.compile(r"^\s*(?:=+\s*)?\d+\s+(passed|failed|skipped|error)\b", re.M)


def _parse_node_lines(output: str) -> Optional[TestSummary]:
    found: Dict[str, int] = {}
    for match in _NODE_LINE.finditer(output):
        found[_NODE_LABEL.get(match.group(1), match.group(1))] = int(match.group(2))
    if "tests" not in found:
        return None
    passed = found.get("pass", 0)
    failed = found.get("fail", 0)
    skipped = found.get("skip", 0)
    total = found["tests"]
    # Sanity: the parts must not exceed the total; if they do, the
    # output is not a coherent summary — treat as unparseable.
    if passed + failed + skipped > total:
        return None
    return TestSummary(tests=total, passed=passed, failed=failed, skipped=skipped)


def _parse_pytest_line(output: str) -> Optional[TestSummary]:
    # The summary is the LAST line that starts with a count word.
    lines = [ln for ln in output.splitlines() if _PYTEST_LINE.match(ln)]
    if not lines:
        return None
    last = lines[-1]
    counts = {word: int(num) for num, word in _PYTEST_COUNTS.findall(last)}
    passed = int(counts.get("passed", 0))
    failed = int(counts.get("failed", 0))
    skipped = int(counts.get("skipped", 0))
    error = int(counts.get("error", 0))
    total = passed + failed + skipped + error
    if total == 0:
        return None
    return TestSummary(tests=total, passed=passed, failed=failed, skipped=skipped, errors=error)


def parse_test_summary(output: str) -> TestSummary:
    """Parse a test summary from observed runner output.

    Tries node/tsx lines first, then the pytest summary line.
    Raises UnparseableOutput when nothing parses — the caller must
    report unknown and write no summary at all.
    """
    for parser in (_parse_node_lines, _parse_pytest_line):
        summary = parser(output)
        if summary is not None:
            return summary
    raise UnparseableOutput(
        "no test-summary lines found in observed output; refusing to "
        "derive counts from unparsed output"
    )


def vectors_accounting(vectors_total: int, skipped: int, failed: int) -> Dict[str, int]:
    """Production-vector accounting from OBSERVED skip/fail counts.

    vectors_total is a suite parameter (the number of production
    vectors the suite defines), not a claimed result. Executed is
    derived, never read from the artifact's own summary.
    """
    executed = max(0, vectors_total - skipped - failed)
    return {
        "vectors_executed": executed,
        "vectors_skipped": skipped,
        "vectors_failed": failed,
    }


def production_compatibility(vectors_total: int, executed: int, failed: int) -> str:
    """Compatibility label, derived from observed counts only."""
    if failed == 0 and executed == vectors_total:
        return "PRODUCTION_COMPATIBLE"
    return "PRODUCTION_COMPATIBILITY_UNVERIFIED"
