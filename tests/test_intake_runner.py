"""Unit tests for intake (intake.py) and the re-runner (runner.py)."""

import json
import sys
from pathlib import Path

import pytest

from witness.intake import extract_status_claims, hash_file, load_claim_file, load_status_claim
from witness.runner import RunnerMissingError, detect_command, run_command

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"


def test_hash_file_is_stable_and_sha256():
    h1 = hash_file(FIXTURES / "tsx_output.txt")
    h2 = hash_file(FIXTURES / "tsx_output.txt")
    assert h1 == h2 and len(h1) == 64


def test_status_claim_extraction_splits_comparable_and_not_checked():
    claimed, not_checked = extract_status_claims(
        json.loads((FIXTURES / "status_claimed_compatible.json").read_text())
    )
    assert claimed == {
        "vectors_executed": 12,
        "vectors_skipped": 0,
        "vectors_failed": 0,
        "production_compatibility": "PRODUCTION_COMPATIBLE",
    }
    # Constitutional counts cannot be derived from a summary-only run.
    assert not_checked == {"constitutional": {"passed": 30, "total": 30}}


def test_load_status_claim_records_provenance(tmp_path):
    artifact = tmp_path / "STATUS.json"
    artifact.write_text((FIXTURES / "status_honest.json").read_text())
    claim = load_status_claim(artifact, author="trace-governance")
    assert claim.artifact_sha256 == hash_file(artifact)
    assert claim.type == "status"
    assert claim.vectors_total == 12
    assert claim.author == "trace-governance"
    assert claim.arrived_at, "intake timestamp must be recorded"
    assert claim.provenance()["artifact_sha256"] == claim.artifact_sha256


def test_load_status_claim_missing_artifact():
    with pytest.raises(FileNotFoundError):
        load_status_claim("/nonexistent/STATUS.json")


def test_load_claim_file_round_trip(tmp_path):
    artifact = tmp_path / "out.txt"
    artifact.write_text("4 passed in 0.01s\n")
    claim_path = tmp_path / "claim.json"
    claim_path.write_text(
        json.dumps(
            {
                "author": "demo",
                "type": "test",
                "claimed": {"tests": 4, "passed": 4, "failed": 0, "skipped": 0},
                "command": [sys.executable, "-m", "pytest", "-q"],
                "cwd": str(tmp_path),
            }
        )
    )
    claim = load_claim_file(artifact, claim_path)
    assert claim.type == "test"
    assert claim.claimed["tests"] == 4
    assert claim.command == [sys.executable, "-m", "pytest", "-q"]


def test_load_claim_file_bad_type(tmp_path):
    artifact = tmp_path / "a.txt"
    artifact.write_text("x")
    claim_path = tmp_path / "c.json"
    claim_path.write_text(json.dumps({"type": "oracle"}))
    with pytest.raises(ValueError, match="unknown claim type"):
        load_claim_file(artifact, claim_path)


def test_run_command_real_python():
    result = run_command([sys.executable, "-c", "print('hello')"])
    assert result.exit_code == 0
    assert "hello" in result.output
    assert "exit 0" in result.excerpt()


def test_run_command_nonzero_exit_is_a_fact_not_an_error():
    result = run_command([sys.executable, "-c", "import sys; sys.exit(3)"])
    assert result.exit_code == 3


def test_run_command_missing_runner():
    with pytest.raises(RunnerMissingError, match="not found on PATH"):
        run_command(["definitely-not-a-real-runner-xyz"])


def test_detect_command_prefers_verify_sh(tmp_path):
    (tmp_path / "verify.sh").write_text("true\n")
    assert detect_command(tmp_path) == ["bash", "verify.sh"]


def test_detect_command_pytest(tmp_path):
    (tmp_path / "pyproject.toml").write_text("")
    assert detect_command(tmp_path, python=sys.executable) == [
        sys.executable,
        "-m",
        "pytest",
        "-q",
    ]


def test_detect_command_unknown_dir(tmp_path):
    assert detect_command(tmp_path) is None
