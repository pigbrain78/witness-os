"""Tests for the SE-hardening merge (Nov 2026 consolidated builds).

Covers, adapted into the local code (not copied wholesale):
- runner: timeout validation, cwd validation, 2,000,000-char output cap
- ledger_audit: strict seq / required-field / dict-payload checks
- ledger: vendored sqlite_backend engages only when NexusOne import fails
"""

import sys
import types
from pathlib import Path

import pytest

from witness.ledger import append_verdict
from witness.ledger_audit import _hash_event, audit_events, audit_nexusone_db
from witness.runner import _MAX_OUTPUT, run_command
from witness.verdict import build_verdict

SHA = "b" * 64


def _verdict(value="approve"):
    return build_verdict(
        artifact_sha256=SHA,
        claimed={"tests": 1},
        observed={"tests": 1},
    )


def _valid_events(n=3):
    """A honestly-built chain of n events, using the audit's own recipe."""
    events = []
    prev = "0" * 64
    for i in range(1, n + 1):
        body = {
            "event_id": f"ev-{i}",
            "timestamp": f"2026-12-09T00:00:0{i}Z",
            "type": "test_event",
            "payload": {"i": i},
        }
        event_hash = _hash_event(prev, body)
        events.append(
            {
                "seq": i,
                "prev_hash": prev,
                "event_hash": event_hash,
                **body,
            }
        )
        prev = event_hash
    return events


# --- runner: timeout validation ---------------------------------------------

@pytest.mark.parametrize("bad", ["abc", "1.5x", None])
def test_runner_rejects_non_integer_timeout(bad):
    with pytest.raises(ValueError, match="timeout must be an integer"):
        run_command([sys.executable, "-c", "print('hi')"], timeout=bad)


@pytest.mark.parametrize("bad", [0, -1, -300])
def test_runner_rejects_non_positive_timeout(bad):
    with pytest.raises(ValueError, match="timeout must be positive"):
        run_command([sys.executable, "-c", "print('hi')"], timeout=bad)


def test_runner_rejects_non_integer_timeout_names_value():
    with pytest.raises(ValueError, match="not-a-timeout"):
        run_command([sys.executable, "-c", "print('hi')"], timeout="not-a-timeout")


# --- runner: cwd validation ---------------------------------------------------

def test_runner_rejects_missing_cwd(tmp_path):
    with pytest.raises(FileNotFoundError, match="cwd does not exist"):
        run_command(
            [sys.executable, "-c", "print('hi')"],
            cwd=tmp_path / "no-such-dir",
        )


def test_runner_rejects_non_directory_cwd(tmp_path):
    a_file = tmp_path / "not-a-dir.txt"
    a_file.write_text("x")
    with pytest.raises(NotADirectoryError, match="cwd is not a directory"):
        run_command([sys.executable, "-c", "print('hi')"], cwd=a_file)


# --- runner: output cap -------------------------------------------------------

def test_runner_caps_stdout_at_2m_tail():
    # 2,100,000 chars out; stored stdout must be exactly the last 2,000,000.
    result = run_command(
        [
            sys.executable,
            "-c",
            "import sys; sys.stdout.write('A'*1500000 + 'B'*600000)",
        ]
    )
    assert result.exit_code == 0
    assert len(result.stdout) == _MAX_OUTPUT == 2_000_000
    # 2,100,000 out, first 100,000 dropped: 1,400,000 A's then 600,000 B's.
    assert result.stdout == "A" * 1_400_000 + "B" * 600_000


def test_runner_small_output_uncapped():
    result = run_command([sys.executable, "-c", "print('hello')"])
    assert result.stdout == "hello\n"


# --- ledger audit: strict checks ----------------------------------------------

def test_audit_honest_chain_still_passes():
    result = audit_events(_valid_events(3))
    assert result.ok is True
    assert result.events == 3
    assert result.first_bad_seq is None


def test_audit_rejects_non_monotonic_seq():
    events = _valid_events(3)
    events[1]["seq"] = 1  # duplicate of the first event's seq
    result = audit_events(events)
    assert result.ok is False
    assert result.first_bad_seq == 1
    assert "strictly increasing" in result.detail


def test_audit_rejects_decreasing_seq():
    events = _valid_events(3)
    events[2]["seq"] = 1  # drops back after seq 2
    result = audit_events(events)
    assert result.ok is False
    assert result.first_bad_seq == 1
    assert "strictly increasing" in result.detail


@pytest.mark.parametrize("field", ["event_id", "timestamp", "type"])
def test_audit_rejects_missing_field(field):
    events = _valid_events(2)
    del events[1][field]
    result = audit_events(events)
    assert result.ok is False
    assert result.first_bad_seq == 2
    assert "missing event_id/timestamp/type" in result.detail


@pytest.mark.parametrize("bad_payload", ["not-a-dict", ["a", "list"], 42, None])
def test_audit_rejects_non_dict_payload(bad_payload):
    events = _valid_events(2)
    events[1]["payload"] = bad_payload
    result = audit_events(events)
    assert result.ok is False
    assert result.first_bad_seq == 2
    assert "payload is not a JSON object" in result.detail


# --- ledger: vendored fallback --------------------------------------------------

def test_append_verdict_falls_back_to_vendored_backend(tmp_path, monkeypatch):
    """Block the NexusOne import; the verdict must still append and verify."""
    # Stub both modules so `from nexus_one.memory import SQLiteBackend`
    # raises ImportError even though NexusOne was imported by other tests.
    pkg_stub = types.ModuleType("nexus_one")
    pkg_stub.__path__ = []
    mem_stub = types.ModuleType("nexus_one.memory")
    monkeypatch.setitem(sys.modules, "nexus_one", pkg_stub)
    monkeypatch.setitem(sys.modules, "nexus_one.memory", mem_stub)

    db = tmp_path / "verdicts.sqlite"
    ok, detail = append_verdict(_verdict(), db)
    assert ok is True
    assert "appended event" in detail

    # The vendored chain verifies under the independent auditor.
    result = audit_nexusone_db(db)
    assert result.ok is True
    assert result.events == 1

    from witness.sqlite_backend import SQLiteBackend

    backend = SQLiteBackend(db)
    try:
        assert backend.verify_chain() is True
        events = backend.replay()
        assert events[-1].type == "witness_verdict"
        assert events[-1].payload["verdict"]["verdict"] == "approve"
    finally:
        backend.close()
