"""Standing verdict ledger (item 3).

Verdicts go to a user-local standing ledger by default
(~/.local/share/witness-os/verdicts.sqlite), overridable with
--ledger, skippable with --no-standing-ledger / --no-ledger, and
readable any time with `witness verdicts` (or one sqlite3 line).
"""

import json
import os
import shutil
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "fixtures"
HONEST_PROJECT = FIXTURES / "honest_project"

from witness.ledger import read_verdicts, standing_ledger_path


def _run_cli(*args, cwd=None, env=None):
    full_env = dict(os.environ)
    if env:
        full_env.update(env)
    return subprocess.run(
        [sys.executable, "-m", "witness", *args],
        cwd=str(cwd or ROOT),
        capture_output=True,
        text=True,
        timeout=300,
        env=full_env,
    )


def _honest_args(artifact):
    return [
        str(artifact),
        "--type", "test",
        "--claimed", json.dumps({"tests": 4, "passed": 4, "failed": 0, "skipped": 0, "errors": 0}),
        "--command", f"{sys.executable} -m pytest -q",
        "--cwd", str(HONEST_PROJECT),
    ]


def _denying_args(artifact):
    # A false claim: 5 claimed, 4 observed -> deny.
    return [
        str(artifact),
        "--type", "test",
        "--claimed", json.dumps({"tests": 5, "passed": 5, "failed": 0, "skipped": 0, "errors": 0}),
        "--command", f"{sys.executable} -m pytest -q",
        "--cwd", str(HONEST_PROJECT),
    ]


def _standing_path(home):
    return Path(home) / ".local" / "share" / "witness-os" / "verdicts.sqlite"


# --- Default: the standing ledger -------------------------------------------

def test_default_ledger_path_is_user_local():
    assert standing_ledger_path() == Path.home() / ".local" / "share" / "witness-os" / "verdicts.sqlite"
    assert "workspace" not in str(standing_ledger_path())


def test_verdict_lands_in_standing_ledger_at_default_path(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    artifact = tmp_path / "claim.json"
    artifact.write_text("{}")
    proc = _run_cli(*_honest_args(artifact), env={"HOME": str(home)})
    assert proc.returncode == 0, proc.stderr
    ledger = _standing_path(home)
    assert ledger.exists(), "verdict must land in the standing ledger by default"
    assert "appended event" in proc.stdout
    conn = sqlite3.connect(str(ledger))
    try:
        rows = conn.execute("SELECT payload FROM events").fetchall()
    finally:
        conn.close()
    assert len(rows) == 1
    payload = json.loads(rows[0][0])
    assert payload["verdict"]["verdict"] == "approve"
    assert payload["provenance"]["checkout"]["mode"] == "in-place"
    # The chain verifies under the vendored backend (NexusOne is not
    # importable under a temp HOME, so this also exercises fallback).
    events, chain_ok = read_verdicts(ledger)
    assert chain_ok is True
    assert events[-1]["type"] == "witness_verdict"


def test_ledger_override_respected_and_default_not_created(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    artifact = tmp_path / "claim.json"
    artifact.write_text("{}")
    override = tmp_path / "gate-ledger.sqlite"
    proc = _run_cli(*_honest_args(artifact), "--ledger", str(override), env={"HOME": str(home)})
    assert proc.returncode == 0, proc.stderr
    assert override.exists()
    assert not _standing_path(home).exists(), "--ledger must redirect the append"


def test_no_standing_ledger_opt_out_leaves_no_file(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    artifact = tmp_path / "claim.json"
    artifact.write_text("{}")
    proc = _run_cli(*_honest_args(artifact), "--no-standing-ledger", env={"HOME": str(home)})
    assert proc.returncode == 0, proc.stderr
    assert not _standing_path(home).exists()
    assert "ledger: skipped" in proc.stdout


def test_no_ledger_alias_still_skips(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    artifact = tmp_path / "claim.json"
    artifact.write_text("{}")
    proc = _run_cli(*_honest_args(artifact), "--no-ledger", env={"HOME": str(home)})
    assert proc.returncode == 0, proc.stderr
    assert not _standing_path(home).exists()


# --- `witness verdicts` ------------------------------------------------------

def test_verdicts_subcommand_lists_and_filters(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    env = {"HOME": str(home)}
    artifact = tmp_path / "claim.json"
    artifact.write_text("{}")
    assert _run_cli(*_honest_args(artifact), env=env).returncode == 0
    assert _run_cli(*_denying_args(artifact), env=env).returncode == 0

    proc = _run_cli("verdicts", env=env)
    assert proc.returncode == 0, proc.stderr
    assert "standing verdict ledger" in proc.stdout
    assert "hash chain valid: True" in proc.stdout
    assert "APPROVE" in proc.stdout
    assert "DENY" in proc.stdout
    assert "tests: claimed 5, observed 4" in proc.stdout

    proc = _run_cli("verdicts", "--verdict", "deny", env=env)
    assert proc.returncode == 0, proc.stderr
    assert "DENY" in proc.stdout
    assert "APPROVE" not in proc.stdout

    proc = _run_cli("verdicts", "--json", env=env)
    assert proc.returncode == 0, proc.stderr
    events = json.loads(proc.stdout)
    assert len(events) == 2
    assert {e["payload"]["verdict"]["verdict"] for e in events} == {"approve", "deny"}


def test_verdicts_subcommand_no_ledger_yet(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    proc = _run_cli("verdicts", env={"HOME": str(home)})
    assert proc.returncode == 0
    assert "no verdicts recorded yet" in proc.stdout


def test_verdicts_subcommand_ledger_override(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    artifact = tmp_path / "claim.json"
    artifact.write_text("{}")
    override = tmp_path / "gate-ledger.sqlite"
    assert _run_cli(*_honest_args(artifact), "--ledger", str(override),
                     env={"HOME": str(home)}).returncode == 0
    proc = _run_cli("verdicts", "--ledger", str(override), env={"HOME": str(home)})
    assert proc.returncode == 0, proc.stderr
    assert "APPROVE" in proc.stdout


def test_read_verdicts_missing_file_raises(tmp_path):
    with pytest.raises(FileNotFoundError, match="no verdict ledger yet"):
        read_verdicts(tmp_path / "nope.sqlite")


def test_documented_sqlite3_one_liner_reads_the_ledger(tmp_path):
    """The README's one-line sqlite3 read must work verbatim."""
    if shutil.which("sqlite3") is None:
        pytest.skip("sqlite3 CLI not available")
    home = tmp_path / "home"
    home.mkdir()
    artifact = tmp_path / "claim.json"
    artifact.write_text("{}")
    assert _run_cli(*_honest_args(artifact), env={"HOME": str(home)}).returncode == 0
    ledger = _standing_path(home)
    proc = subprocess.run(
        ["sqlite3", str(ledger),
         "SELECT seq, json_extract(payload,'$.verdict.verdict') FROM events ORDER BY seq DESC LIMIT 20;"],
        capture_output=True, text=True, timeout=60,
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == "1|approve"
