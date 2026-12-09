"""Unit tests for cross-check, ledger audit, drift, and ledger append."""

import json
import sqlite3
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path.home() / "workspace" / "NexusOne"))

from witness.crosscheck import digest_file, verify_cross_check
from witness.drift import detect_drift
from witness.ledger import append_verdict
from witness.ledger_audit import audit_events, audit_nexusone_db
from witness.verdict import build_verdict

SHA = "b" * 64


def _verdict(value="approve"):
    return build_verdict(
        artifact_sha256=SHA,
        claimed={"tests": 1},
        observed={"tests": 1},
    )


# --- cross-check ------------------------------------------------------------

def test_cross_check_matching_files(tmp_path):
    a = tmp_path / "a.bin"
    b = tmp_path / "b.bin"
    a.write_bytes(b"same bytes")
    b.write_bytes(b"same bytes")
    obs = verify_cross_check(a, b)
    assert obs["digests_match"] is True
    assert obs["digest_a"] == digest_file(a) == obs["digest_b"]


def test_cross_check_differing_files(tmp_path):
    a = tmp_path / "a.bin"
    b = tmp_path / "b.bin"
    a.write_bytes(b"one")
    b.write_bytes(b"two")
    assert verify_cross_check(a, b)["digests_match"] is False


# --- ledger audit -----------------------------------------------------------

def _make_chain(path, n=3):
    """Build a real NexusOne SQLite chain (read-only import, untouched)."""
    from nexus_one.memory import SQLiteBackend

    backend = SQLiteBackend(path)
    try:
        for i in range(n):
            backend.append_event("test_event", {"i": i})
        return backend.replay()
    finally:
        backend.close()


def test_audit_clean_chain_ok(tmp_path):
    db = tmp_path / "chain.sqlite"
    _make_chain(db, 3)
    result = audit_nexusone_db(db)
    assert result.ok is True
    assert result.events == 3
    assert result.first_bad_seq is None


def test_audit_detects_tamper_at_seq(tmp_path):
    db = tmp_path / "chain.sqlite"
    _make_chain(db, 3)
    conn = sqlite3.connect(str(db))
    row = conn.execute("SELECT payload FROM events WHERE seq=2").fetchone()
    payload = json.loads(row[0])
    payload["i"] = 999  # flip one value, like scenario 3's one-byte flip
    conn.execute(
        "UPDATE events SET payload=? WHERE seq=2", (json.dumps(payload),)
    )
    conn.commit()
    conn.close()
    result = audit_nexusone_db(db)
    assert result.ok is False
    assert result.first_bad_seq == 2


def test_audit_missing_file(tmp_path):
    result = audit_nexusone_db(tmp_path / "nope.sqlite")
    assert result.ok is False
    assert "not found" in result.detail


def test_audit_events_empty_chain_ok():
    assert audit_events([]).ok is True


# --- drift ------------------------------------------------------------------

def test_drift_flags_approve_to_unknown_trend():
    verdicts = ["approve"] * 5 + ["unknown"] * 5
    report = detect_drift(verdicts)
    assert report.flagged is True
    assert "approve rate fell" in report.reason


def test_drift_clean_history_not_flagged():
    assert detect_drift(["approve"] * 10).flagged is False


def test_drift_short_history_not_flagged():
    report = detect_drift(["approve"] * 4)
    assert report.flagged is False
    assert "insufficient history" in report.reason


def test_drift_unknown_streak_flagged():
    verdicts = ["approve"] * 5 + ["unknown"] * 5
    assert detect_drift(verdicts).flagged is True


# --- ledger append (fail-soft) ----------------------------------------------

def test_append_verdict_to_sqlite(tmp_path):
    db = tmp_path / "verdicts.sqlite"
    ok, detail = append_verdict(_verdict(), db)
    assert ok is True
    assert "appended event" in detail
    from nexus_one.memory import SQLiteBackend

    backend = SQLiteBackend(db)
    try:
        assert backend.verify_chain() is True
        events = backend.replay()
        assert events[-1].type == "witness_verdict"
        assert events[-1].payload["verdict"]["verdict"] == "approve"
    finally:
        backend.close()


def test_append_verdict_fail_soft_on_bad_path(tmp_path):
    # A directory as the database path cannot be opened as SQLite.
    ok, detail = append_verdict(_verdict(), tmp_path)
    assert ok is False
    assert "ledger unavailable" in detail
