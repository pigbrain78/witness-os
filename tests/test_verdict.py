"""Unit tests for the verdict schema and decision rules (verdict.py)."""

import pytest

from witness.verdict import Verdict, build_verdict, compare, format_mismatch

SHA = "a" * 64


def test_schema_keys_exact():
    v = build_verdict(
        artifact_sha256=SHA,
        claimed={"tests": 4},
        observed={"tests": 4, "passed": 4},
    )
    d = v.to_dict()
    assert list(d.keys()) == [
        "verdict",
        "claim",
        "observed",
        "evidence",
        "mismatches",
        "blind_spots",
        "checked_at",
        "checker",
    ]
    assert d["checker"] == "witness-os v1"
    assert d["claim"] == {"artifact": SHA, "claimed": {"tests": 4}}


def test_approve_requires_every_field_observed():
    v = build_verdict(
        artifact_sha256=SHA, claimed={"tests": 4, "passed": 4}, observed={"tests": 4, "passed": 4}
    )
    assert v.verdict == "approve"
    assert v.mismatches == []


def test_unobserved_field_downgrades_to_unknown():
    mismatches, unobserved = compare({"tests": 4, "passed": 4}, {"tests": 4})
    assert mismatches == []
    assert unobserved == ["passed"]
    v = build_verdict(
        artifact_sha256=SHA,
        claimed={"tests": 4, "passed": 4},
        observed={"tests": 4},
        mismatches=mismatches,
        unobserved=unobserved,
    )
    assert v.verdict == "unknown"
    assert any("passed" in b for b in v.blind_spots)


def test_mismatch_beats_unobserved_field():
    """Precedence, pinned: a proven false claim is a deny even if
    another field could not be observed."""
    mismatches, unobserved = compare(
        {"tests": 4, "passed": 4}, {"tests": 3}
    )
    assert mismatches == ["tests: claimed 4, observed 3"]
    assert unobserved == ["passed"]
    v = build_verdict(
        artifact_sha256=SHA,
        claimed={"tests": 4, "passed": 4},
        observed={"tests": 3},
        mismatches=mismatches,
        unobserved=unobserved,
    )
    assert v.verdict == "deny"


def test_deny_requires_named_mismatch():
    with pytest.raises(ValueError, match="named mismatch"):
        Verdict(
            verdict="deny",
            claim={"artifact": SHA, "claimed": {}},
            observed={},
            blind_spots=["x"],
        )


def test_every_verdict_names_blind_spots():
    with pytest.raises(ValueError, match="blind spots"):
        Verdict(
            verdict="approve",
            claim={"artifact": SHA, "claimed": {}},
            observed={},
            blind_spots=[],
        )
    v = build_verdict(artifact_sha256=SHA, claimed={}, observed={})
    assert v.blind_spots, "approve must still name blind spots"
    assert v.verdict == "approve"


def test_run_failure_forces_unknown():
    v = build_verdict(
        artifact_sha256=SHA,
        claimed={"tests": 4},
        observed={},
        mismatches=["tests: claimed 4, observed 3"],
        run_failed=True,
        run_reason="runner not found",
    )
    # A check that could not complete cannot deny: unknown.
    assert v.verdict == "unknown"


def test_mismatch_format():
    assert format_mismatch("vectors_executed", 12, 0) == "vectors executed: claimed 12, observed 0"


def test_invalid_verdict_rejected():
    with pytest.raises(ValueError):
        Verdict(
            verdict="maybe",
            claim={"artifact": SHA, "claimed": {}},
            observed={},
            blind_spots=["x"],
        )
