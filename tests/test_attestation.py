"""Attestation export: binding, tamper detection, releasable rules."""

import copy
import json
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from witness.attestation import (  # noqa: E402
    AttestationError,
    build_attestation,
    sha256_canonical,
    verify_attestation,
)

ROOT = Path(__file__).resolve().parent.parent
CONFIG_SHA = "a" * 64
NOW = datetime(2026, 12, 12, 12, 0, tzinfo=timezone.utc)


def verdict(kind="approve", *, checked_at=None):
    return {
        "verdict": kind,
        "claim": {"artifact": "b" * 64, "claimed": {"tests": 2, "passed": 2}},
        "observed": {"tests": 2, "passed": 2 if kind == "approve" else 1},
        "evidence": ["cmd: pytest -q (exit 0)"],
        "mismatches": [] if kind == "approve" else ["passed: claimed 2, observed 1"],
        "blind_spots": ["did not inspect the test code for correctness"],
        "checked_at": (checked_at or NOW).isoformat(),
        "checker": "witness-os v1",
    }


def release_check(*, outcome="cleared", checked_at=None, config_sha=CONFIG_SHA):
    return {
        "release": "demo-1.0.0",
        "repo": "pigbrain78/demo",
        "ref": "deadbeef",
        "destination": "github-push",
        "config_sha256": config_sha,
        "outcome": outcome,
        "gates": [
            {
                "gate": "github-push",
                "outcome": "cleared" if outcome == "cleared" else "blocked",
                "checks": [
                    {
                        "check": "tests",
                        "outcome": "pass" if outcome == "cleared" else "blocked",
                        "verdict": "approve" if outcome == "cleared" else "deny",
                        "verdict_checked_at": (checked_at or NOW).isoformat(),
                        "max_age_seconds": 3600,
                        "mismatches": [],
                        "blind_spots": [],
                        "reason": None,
                        "unknown_policy": "block",
                    }
                ],
            }
        ],
        "not_configured": [],
        "supplied_verdicts": [],
        "checked_at": (checked_at or NOW).isoformat(),
        "checker": "release-os v1",
        "ledger": {"appended": True, "event_seq": 7, "detail": "appended"},
    }


def approval(*, config_sha=CONFIG_SHA, check_seq=7):
    return {
        "release": "demo-1.0.0",
        "repo": "pigbrain78/demo",
        "ref": "deadbeef",
        "destination": "github-push",
        "config_sha256": config_sha,
        "check_event_seq": check_seq,
        "approver": "Angela",
        "note": None,
        "approved_at": NOW.isoformat(),
        "checker": "release-os v1",
    }


def build(**overrides):
    kwargs = dict(
        verdict=verdict(),
        release_check=release_check(),
        approval=approval(),
        config_sha256=CONFIG_SHA,
        exported_at=NOW.isoformat(),
    )
    kwargs.update(overrides)
    return build_attestation(**kwargs)


def test_releasable_attestation_verifies_offline():
    att = build()
    assert att["_type"] == "https://in-toto.io/Statement/v1"
    assert att["subject"][0]["digest"]["sha256"] == CONFIG_SHA
    assert att["predicate"]["releasable"] is True
    assert att["predicate"]["unsigned"] is True
    result = verify_attestation(att, expected_config_sha256=CONFIG_SHA)
    assert result["valid"] is True
    assert result["releasable"] is True
    assert result["errors"] == []


@pytest.mark.parametrize(
    "mutate",
    [
        lambda a: a["predicate"]["witnessVerdict"].__setitem__("verdict", "deny"),
        lambda a: a["subject"][0]["digest"].__setitem__("sha256", "c" * 64),
        lambda a: a["predicate"]["humanApproval"].__setitem__("approver", "Mallory"),
        lambda a: a["predicate"].__setitem__(
            "exportedAt", (NOW + timedelta(hours=2)).isoformat()
        ),
        lambda a: a["predicate"]["releaseCheck"].__setitem__("outcome", "blocked"),
    ],
)
def test_tampering_fails_verification(mutate):
    att = build()
    mutate(att)
    result = verify_attestation(att)
    assert result["valid"] is False
    assert result["releasable"] is False
    assert result["errors"]


def test_recomputed_digest_cannot_launder_deny_into_releasable():
    att = build()
    att["predicate"]["witnessVerdict"]["verdict"] = "deny"
    att["predicate"]["bindings"]["verdictSha256"] = sha256_canonical(
        att["predicate"]["witnessVerdict"]
    )
    without = copy.deepcopy(att)
    del without["predicate"]["attestationDigest"]
    att["predicate"]["attestationDigest"] = {"sha256": sha256_canonical(without)}
    result = verify_attestation(att)
    assert result["valid"] is False
    assert result["releasable"] is False
    assert any("claims releasable" in e for e in result["errors"])


@pytest.mark.parametrize("kind", ["deny", "unknown"])
def test_deny_and_unknown_cannot_export_as_releasable(kind):
    with pytest.raises(AttestationError):
        build(verdict=verdict(kind))
    att = build(verdict=verdict(kind), require_releasable=False)
    assert att["predicate"]["releasable"] is False
    result = verify_attestation(att)
    assert result["valid"] is True
    assert result["releasable"] is False


def test_stale_verdict_cannot_export_as_releasable():
    stale = NOW - timedelta(hours=2)
    with pytest.raises(AttestationError, match="stale"):
        build(verdict=verdict(checked_at=stale))
    att = build(verdict=verdict(checked_at=stale), require_releasable=False)
    assert att["predicate"]["releasable"] is False
    assert verify_attestation(att)["releasable"] is False


def test_approval_for_other_config_cannot_export_as_releasable():
    with pytest.raises(AttestationError, match="approval config_sha256"):
        build(approval=approval(config_sha="d" * 64))


def test_cli_attest_and_verify_round_trip(tmp_path):
    files = {}
    for name, data in (
        ("verdict", verdict()),
        ("check", release_check()),
        ("approval", approval()),
    ):
        path = tmp_path / f"{name}.json"
        path.write_text(json.dumps(data))
        files[name] = path
    out = tmp_path / "attestation.json"
    proc = subprocess.run(
        [
            sys.executable, "-m", "witness", "attest",
            "--verdict", str(files["verdict"]),
            "--release-check", str(files["check"]),
            "--approval", str(files["approval"]),
            "--config-sha256", CONFIG_SHA,
            "--exported-at", NOW.isoformat(),
            "--out", str(out),
        ],
        cwd=str(ROOT), capture_output=True, text=True, timeout=60,
    )
    assert proc.returncode == 0, proc.stderr
    proc = subprocess.run(
        [
            sys.executable, "-m", "witness", "verify-attestation", str(out),
            "--config-sha256", CONFIG_SHA,
        ],
        cwd=str(ROOT), capture_output=True, text=True, timeout=60,
    )
    assert proc.returncode == 0, proc.stderr
    assert json.loads(proc.stdout)["releasable"] is True
