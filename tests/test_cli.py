"""End-to-end CLI tests: `python -m witness <artifact>`."""

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "fixtures"


def run_cli(*args, cwd=None):
    return subprocess.run(
        [sys.executable, "-m", "witness", *args],
        cwd=str(cwd or ROOT),
        capture_output=True,
        text=True,
        timeout=120,
    )


def _verdict_json(proc):
    """The verdict JSON is the last {...} block on stdout."""
    text = proc.stdout
    start = text.rfind("\n{")
    return json.loads(text[start:])


def test_cli_honest_claim_approves(tmp_path):
    artifact = tmp_path / "claim.json"
    artifact.write_text("{}")
    proc = run_cli(
        str(artifact),
        "--type", "test",
        "--claimed", json.dumps({"tests": 4, "passed": 4, "failed": 0, "skipped": 0, "errors": 0}),
        "--command", f"{sys.executable} -m pytest -q",
        "--cwd", str(FIXTURES / "honest_project"),
        "--no-ledger",
    )
    assert proc.returncode == 0, proc.stderr
    assert _verdict_json(proc)["verdict"] == "approve"


def test_cli_founding_regression_denies(tmp_path):
    proc = run_cli(
        str(FIXTURES / "status_claimed_compatible.json"),
        "--command", f"cat {FIXTURES / 'tsx_output.txt'}",
        "--no-ledger",
    )
    assert proc.returncode == 0, proc.stderr
    verdict = _verdict_json(proc)
    assert verdict["verdict"] == "deny"
    assert "vectors executed: claimed 12, observed 0" in verdict["mismatches"]


def test_cli_missing_artifact_exits_2():
    proc = run_cli("/nonexistent/STATUS.json", "--no-ledger")
    assert proc.returncode == 2
    assert "not found" in proc.stderr


def test_cli_json_only(tmp_path):
    artifact = tmp_path / "claim.json"
    artifact.write_text("{}")
    proc = run_cli(
        str(artifact),
        "--type", "test",
        "--claimed", json.dumps({"tests": 4, "passed": 4, "failed": 0, "skipped": 0, "errors": 0}),
        "--command", f"{sys.executable} -m pytest -q",
        "--cwd", str(FIXTURES / "honest_project"),
        "--no-ledger",
        "--json",
    )
    assert proc.returncode == 0, proc.stderr
    verdict = json.loads(proc.stdout)
    assert verdict["verdict"] == "approve"
    assert verdict["checker"] == "witness-os v1"


def test_cli_appends_verdict_to_ledger(tmp_path):
    sys.path.insert(0, str(Path.home() / "workspace" / "NexusOne"))
    from nexus_one.memory import SQLiteBackend

    artifact = tmp_path / "claim.json"
    artifact.write_text("{}")
    ledger = tmp_path / "verdicts.sqlite"
    proc = run_cli(
        str(artifact),
        "--type", "test",
        "--claimed", json.dumps({"tests": 4, "passed": 4, "failed": 0, "skipped": 0, "errors": 0}),
        "--command", f"{sys.executable} -m pytest -q",
        "--cwd", str(FIXTURES / "honest_project"),
        "--ledger", str(ledger),
    )
    assert proc.returncode == 0, proc.stderr
    assert "appended event" in proc.stdout
    backend = SQLiteBackend(ledger)
    try:
        assert backend.verify_chain() is True
        assert backend.replay()[-1].type == "witness_verdict"
    finally:
        backend.close()


def test_cli_no_command_and_nothing_detected(tmp_path):
    artifact = tmp_path / "STATUS.json"
    artifact.write_text((FIXTURES / "status_honest.json").read_text())
    proc = run_cli(str(artifact), "--no-ledger")
    assert proc.returncode == 2
    assert "no re-run command" in proc.stderr
