"""Unit tests for the re-deriver (derive.py).

The parser-fix precedent, pinned: both '# tests N' and 'ℹ tests N'
must parse, and unparseable output must fail closed.
"""

import pytest
from pathlib import Path

from witness.derive import (
    UnparseableOutput,
    parse_test_summary,
    production_compatibility,
    vectors_accounting,
)

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"


def test_node_hash_lines_parse():
    out = "# tests 56\n# pass 44\n# fail 0\n# skip 12\n"
    s = parse_test_summary(out)
    assert (s.tests, s.passed, s.failed, s.skipped) == (56, 44, 0, 12)


def test_node_info_lines_parse():
    """tsx prints 'ℹ tests N' — the exact line the buggy generator missed."""
    out = FIXTURES.joinpath("tsx_output.txt").read_text()
    s = parse_test_summary(out)
    assert (s.tests, s.passed, s.failed, s.skipped) == (56, 44, 0, 12)


def test_mixed_hash_and_info_lines_parse():
    out = "# tests 10\nℹ pass 9\n# fail 1\nℹ skip 0\n"
    s = parse_test_summary(out)
    assert (s.tests, s.passed, s.failed, s.skipped) == (10, 9, 1, 0)


def test_pytest_summary_line_parses():
    out = "....\n4 passed in 0.12s\n"
    s = parse_test_summary(out)
    assert (s.tests, s.passed, s.failed, s.skipped) == (4, 4, 0, 0)


def test_pytest_decorated_summary_parses():
    out = "================ 1 failed, 45 passed, 2 skipped in 0.50s ================\n"
    s = parse_test_summary(out)
    assert (s.tests, s.passed, s.failed, s.skipped) == (48, 45, 1, 2)


def test_pytest_last_summary_line_wins():
    out = "2 passed in 0.01s\n5 passed, 1 failed in 0.03s\n"
    s = parse_test_summary(out)
    assert (s.tests, s.passed, s.failed, s.skipped) == (6, 5, 1, 0)


def test_unparseable_output_raises():
    with pytest.raises(UnparseableOutput):
        parse_test_summary("some log lines\nno summary here\n")


def test_empty_output_raises():
    with pytest.raises(UnparseableOutput):
        parse_test_summary("")


def test_incoherent_node_counts_raise():
    # Parts exceeding the total is not a coherent summary.
    with pytest.raises(UnparseableOutput):
        parse_test_summary("# tests 2\n# pass 5\n# fail 0\n# skip 0\n")


def test_vectors_accounting():
    acc = vectors_accounting(12, skipped=12, failed=0)
    assert acc == {"vectors_executed": 0, "vectors_skipped": 12, "vectors_failed": 0}
    assert vectors_accounting(12, 0, 0)["vectors_executed"] == 12


def test_production_compatibility_derived():
    assert production_compatibility(12, 12, 0) == "PRODUCTION_COMPATIBLE"
    assert production_compatibility(12, 0, 0) == "PRODUCTION_COMPATIBILITY_UNVERIFIED"
    assert production_compatibility(12, 11, 1) == "PRODUCTION_COMPATIBILITY_UNVERIFIED"
