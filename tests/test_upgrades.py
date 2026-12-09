"""Reddit-driven upgrades (2026-12-09).

W1 — --timeout plumbed through verify()/second_witness() to the
     runner (MambaBench full-bench claim: the 300s cap made it
     UNKNOWN; now verifiable with e.g. --timeout 2100).
W2 — inline-code re-run commands refused (Conartist hardening):
     a claim file's command must be a project's own test harness,
     never python -c / node -e / bash -c.
W3 — shared-producer blind spot on cross claims (VerifyAgent
     finding): agreement between two artifacts from one producer
     is not independent evidence.
W4 — evidence-verbatim regression test: every evidence line's
     output portion must be a verbatim substring of the observed
     runner output.
"""

import json
import subprocess
import sys
from pathlib import Path

import pytest

from witness.intake import Claim, hash_file, load_claim_file, load_status_claim
from witness.runner import RunResult, run_command
from witness.witness import (
    second_witness,
    validate_command,
    verify,
    verify_cross,
    verify_status,
    verify_test,
)

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "fixtures"
HONEST_PROJECT = FIXTURES / "honest_project"
SLOW_SUMMARY = Path(__file__).resolve().parent / "fixtures" / "slow_summary.py"


def _run_cli(*args, cwd=None):
    return subprocess.run(
        [sys.executable, "-m", "witness", *args],
        cwd=str(cwd or ROOT),
        capture_output=True,
        text=True,
        timeout=120,
    )


def _verdict_json(proc):
    text = proc.stdout
    start = text.rfind("\n{")
    return json.loads(text[start:])


# --- W1: --timeout plumbing -------------------------------------------------

def _slow_claim(tmp_path, sleep_s):
    artifact = tmp_path / "claim.json"
    artifact.write_text("{}")
    return Claim(
        artifact=artifact,
        artifact_sha256=hash_file(artifact),
        claimed={"tests": 2, "passed": 2, "failed": 0, "skipped": 0, "errors": 0},
        type="test",
        command=[sys.executable, str(SLOW_SUMMARY), str(sleep_s)],
        cwd=tmp_path,
        author="test",
        source="test",
    )


def test_w1_timeout_too_short_is_unknown(tmp_path):
    """Sleep 2s, timeout 1s: unknown, and the reason names the timeout."""
    verdict = verify_test(_slow_claim(tmp_path, 2), timeout=1)
    assert verdict.verdict == "unknown"
    assert any("timed out after 1s" in b for b in verdict.blind_spots)
    assert any("timed out after 1s" in e for e in verdict.evidence)


def test_w1_timeout_long_enough_approves(tmp_path):
    verdict = verify_test(_slow_claim(tmp_path, 2), timeout=10)
    assert verdict.verdict == "approve"
    assert verdict.observed["tests"] == 2
    assert verdict.observed["passed"] == 2


def test_w1_timeout_plumbed_through_verify_and_second_witness(tmp_path):
    assert verify(_slow_claim(tmp_path, 2), timeout=1).verdict == "unknown"
    assert second_witness(_slow_claim(tmp_path, 2), timeout=10).verdict == "approve"


def test_w1_cli_timeout(tmp_path):
    """End to end: --timeout 1 is unknown, --timeout 10 approves."""
    artifact = tmp_path / "claim.json"
    artifact.write_text("{}")
    claimed = json.dumps(
        {"tests": 2, "passed": 2, "failed": 0, "skipped": 0, "errors": 0}
    )
    base = [
        str(artifact),
        "--type", "test",
        "--claimed", claimed,
        "--command", f"{sys.executable} {SLOW_SUMMARY} 2",
        "--cwd", str(tmp_path),
        "--no-ledger",
    ]
    short = _run_cli(*base, "--timeout", "1")
    assert short.returncode == 0, short.stderr
    assert _verdict_json(short)["verdict"] == "unknown"
    long = _run_cli(*base, "--timeout", "10")
    assert long.returncode == 0, long.stderr
    assert _verdict_json(long)["verdict"] == "approve"


# --- W2: inline-code refusal ------------------------------------------------

def test_w2_inline_code_refused():
    with pytest.raises(ValueError, match="refusing to re-run inline code"):
        validate_command(["python", "-c", "print(1)"])
    with pytest.raises(ValueError, match="refusing to re-run inline code"):
        validate_command(["bash", "-c", "echo hi"])
    with pytest.raises(ValueError, match="refusing to re-run inline code"):
        validate_command(["node", "-e", "console.log(1)"])
    with pytest.raises(ValueError, match="refusing to re-run inline code"):
        validate_command(["sh", "-c", "true"])


def test_w2_harness_commands_pass():
    validate_command(["python", "-m", "pytest", "-q"])
    validate_command(["bash", "verify.sh"])
    validate_command(["npm", "test"])


def _inline_claim(tmp_path, claim_type="test"):
    artifact = tmp_path / "claim.json"
    artifact.write_text("{}")
    return Claim(
        artifact=artifact,
        artifact_sha256=hash_file(artifact),
        claimed={"tests": 1, "passed": 1, "failed": 0, "skipped": 0, "errors": 0},
        type=claim_type,
        command=["python", "-c", "print(1)"],
        cwd=tmp_path,
        author="test",
        source="test",
    )


def test_w2_verify_refuses_inline_code_before_running(tmp_path):
    """The refusal happens before anything runs — no output, no
    verdict, just the ValueError."""
    with pytest.raises(ValueError, match="refusing to re-run inline code"):
        verify_test(_inline_claim(tmp_path))
    with pytest.raises(ValueError, match="refusing to re-run inline code"):
        verify_status(_inline_claim(tmp_path, claim_type="status"))
    with pytest.raises(ValueError, match="refusing to re-run inline code"):
        verify(_inline_claim(tmp_path))


def test_w2_cli_inline_code_exits_2(tmp_path):
    artifact = tmp_path / "claim.json"
    artifact.write_text("{}")
    claim_path = tmp_path / "inline.json"
    claim_path.write_text(
        json.dumps(
            {
                "type": "test",
                "claimed": {"tests": 1, "passed": 1, "failed": 0, "skipped": 0, "errors": 0},
                "command": ["python", "-c", "print(1)"],
                "cwd": str(tmp_path),
            }
        )
    )
    proc = _run_cli(str(artifact), "--claim", str(claim_path), "--no-ledger")
    assert proc.returncode == 2
    assert "refusing to re-run inline code" in proc.stderr


# --- W3: shared-producer blind spot -----------------------------------------

def _cross_claim(tmp_path, producer_a=None, producer_b=None):
    a = tmp_path / "a.bin"
    b = tmp_path / "b.bin"
    a.write_bytes(b"identical")
    b.write_bytes(b"identical")
    return Claim(
        artifact=a,
        artifact_sha256=hash_file(a),
        claimed={"digests_match": True},
        type="cross",
        cross_a=a,
        cross_b=b,
        producer_a=producer_a,
        producer_b=producer_b,
        author="test",
        source="test",
    )


def test_w3_same_producer_is_not_independent_evidence(tmp_path):
    verdict = verify_cross(
        _cross_claim(tmp_path, "sovereign-envelope-py", "sovereign-envelope-py")
    )
    assert verdict.verdict == "approve"
    assert any(
        "both artifacts were produced by the same implementation "
        "(sovereign-envelope-py) — agreement is not independent evidence" in b
        for b in verdict.blind_spots
    )


def test_w3_different_producers_noted(tmp_path):
    verdict = verify_cross(_cross_claim(tmp_path, "envelope-ts", "envelope-py"))
    assert verdict.verdict == "approve"
    assert any(
        "different implementations" in b
        and "envelope-ts" in b
        and "envelope-py" in b
        for b in verdict.blind_spots
    )


def test_w3_no_producers_no_change(tmp_path):
    verdict = verify_cross(_cross_claim(tmp_path))
    assert verdict.verdict == "approve"
    assert not any(
        "producer" in b or "implementation" in b for b in verdict.blind_spots
    )


def test_w3_load_claim_file_passes_producers(tmp_path):
    artifact = tmp_path / "a.bin"
    artifact.write_bytes(b"identical")
    claim_path = tmp_path / "cross.json"
    claim_path.write_text(
        json.dumps(
            {
                "type": "cross",
                "claimed": {"digests_match": True},
                "cross_a": str(tmp_path / "a.bin"),
                "cross_b": str(tmp_path / "b.bin"),
                "producer_a": "envelope-ts",
                "producer_b": "envelope-py",
            }
        )
    )
    (tmp_path / "b.bin").write_bytes(b"identical")
    claim = load_claim_file(artifact, claim_path)
    assert claim.producer_a == "envelope-ts"
    assert claim.producer_b == "envelope-py"
    assert verify_cross(claim).verdict == "approve"


# --- W4: evidence-verbatim regression test ----------------------------------

def _check_evidence_verbatim(verdict, observed_output):
    """Every evidence line's output portion — the part after the
    'cmd: ...' header line — must be a verbatim substring of the
    observed runner output. Lines with no output portion (e.g. the
    runner-missing line) are skipped."""
    assert verdict.evidence, "a verdict with a run must carry evidence"
    for line in verdict.evidence:
        assert line.startswith("cmd: "), f"evidence line has no cmd header: {line!r}"
        if "\n" not in line:
            continue  # no output portion (e.g. runner missing)
        _header, output_part = line.split("\n", 1)
        assert output_part in observed_output, (
            f"evidence output is not verbatim observed output:\n{output_part!r}\n"
            f"observed:\n{observed_output!r}"
        )


def test_w4_evidence_is_verbatim_observed_output(tmp_path):
    """Status + test verdicts over a fake runner, a timed-out run,
    and a real re-run: evidence anchors to verbatim output."""
    node_output = "# tests 4\n# pass 4\n# fail 0\n# skip 0\n"
    seen = {}

    def recording_runner(command, cwd=None, timeout=300):
        result = RunResult(
            command=list(command),
            cwd=str(cwd or ""),
            exit_code=0,
            stdout=node_output,
            stderr="",
            timeout_s=timeout,
        )
        seen["output"] = result.output
        return result

    # Status verdict over the fake runner.
    claim = load_status_claim(
        FIXTURES / "status_honest.json",
        author="trace-governance",
        command=["bash", "verify.sh"],
    )
    _check_evidence_verbatim(
        verify_status(claim, runner=recording_runner), seen["output"]
    )

    # Test verdict over the fake runner.
    artifact = tmp_path / "claim.json"
    artifact.write_text("{}")
    test_claim = Claim(
        artifact=artifact,
        artifact_sha256=hash_file(artifact),
        claimed={"tests": 4, "passed": 4, "failed": 0, "skipped": 0, "errors": 0},
        type="test",
        command=["bash", "verify.sh"],
        cwd=tmp_path,
        author="test",
        source="test",
    )
    _check_evidence_verbatim(
        verify_test(test_claim, runner=recording_runner), seen["output"]
    )

    # Timed-out run: the partial output is still verbatim.
    def timeout_runner(command, cwd=None, timeout=300):
        result = RunResult(
            command=list(command),
            cwd=str(cwd or ""),
            exit_code=None,
            stdout="partial output\n",
            stderr="",
            timed_out=True,
            timeout_s=timeout,
        )
        seen["timeout_output"] = result.output
        return result

    _check_evidence_verbatim(
        verify_test(test_claim, runner=timeout_runner),
        seen["timeout_output"],
    )

    # Real re-run: record the actual runner output, then check.
    recorded = {}

    def real_recording_runner(command, cwd=None, timeout=300):
        result = run_command(command, cwd=cwd, timeout=timeout)
        recorded["output"] = result.output
        return result

    real_claim = Claim(
        artifact=artifact,
        artifact_sha256=hash_file(artifact),
        claimed={"tests": 4, "passed": 4, "failed": 0, "skipped": 0, "errors": 0},
        type="test",
        command=[sys.executable, "-m", "pytest", "-q"],
        cwd=HONEST_PROJECT,
        author="test",
        source="test",
    )
    verdict = verify_test(real_claim, runner=real_recording_runner)
    assert verdict.verdict == "approve"
    _check_evidence_verbatim(verdict, recorded["output"])
