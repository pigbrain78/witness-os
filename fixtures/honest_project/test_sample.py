"""Honest fixture project: a tiny suite whose claims are true.

Used by scenario 2 (honest claim) and the demo: Witness OS re-runs
this suite for real and re-derives 4 passed / 0 failed / 0 skipped.
"""


def test_addition():
    assert 1 + 1 == 2


def test_subtraction():
    assert 5 - 3 == 2


def test_string():
    assert "witness".upper() == "WITNESS"


def test_list():
    assert len([1, 2, 3]) == 3
