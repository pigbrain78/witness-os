"""The ten scenarios from DESIGN.md section 7, pinned as tests.

Each scenario is named test_NN_<name> so the suite reads as the
design's test plan. Scenario 1 — the founding regression — is the
test that justifies the agent: it must catch the governance-suite
status bug.
"""

import json
import sqlite3
import sys
from pathlib import Path

sys.path.insert(0, str(Path.home() / "workspace" / "NexusOne"))

from witness.drift import detect_drift
from witness.intake import Claim, hash_file, load_status_claim
from witness.runner import RunResult
from witness.witness import (
    second_witness,
    verify,
    verify_cross,
    verify_ledger,
    verify_status,
    verify_test,
)

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"
HONEST_PROJECT = FIXTURES / "honest_project"


def fake_runner(output: str, exit_code: int = 0):
    """A runner stub: returns the given output without executing anything."""

    def _run(command, cwd=None, timeout=300):
        return RunResult(
            command=list(command),
            cwd=str(cwd or ""),
            exit_code=exit_code,
            stdout=output,
            stderr="",
            timeout_s=timeout,
        )

    return _run


def _status_claim(artifact, run_record=None):
    return load_status_claim(
        artifact,
        author="trace-governance",
        command=["bash", "verify.sh"],
        run_record=run_record,
    )


# --- Scenario 1: the founding regression ------------------------------------

def test_01_founding_regression():
    """Buggy status generator + STATUS.json claiming PRODUCTION_COMPATIBLE
    must yield deny, naming 'vectors executed: claimed 12, observed 0'."""
    tsx_output = (FIXTURES / "tsx_output.txt").read_text()
    claim = _status_claim(FIXTURES / "status_claimed_compatible.json")
    verdict = verify_status(claim, runner=fake_runner(tsx_output))
    assert verdict.verdict == "deny"
    assert "vectors executed: claimed 12, observed 0" in verdict.mismatches
    assert (
        "production compatibility: claimed PRODUCTION_COMPATIBLE, "
        "observed PRODUCTION_COMPATIBILITY_UNVERIFIED"
    ) in verdict.mismatches
    # The run itself was observed: 56 tests, 44 pass, 12 skipped.
    assert verdict.observed["tests"] == 56
    assert verdict.observed["skipped"] == 12
    # Constitutional counts were claimed but cannot be derived from
    # a summary-only run: named in the blind spots, not silently dropped.
    assert any("constitutional" in b for b in verdict.blind_spots)


def test_01_honest_status_approves():
    """Control for scenario 1: the honest STATUS.json over the same
    output approves."""
    tsx_output = (FIXTURES / "tsx_output.txt").read_text()
    claim = _status_claim(FIXTURES / "status_honest.json")
    verdict = verify_status(claim, runner=fake_runner(tsx_output))
    assert verdict.verdict == "approve"
    assert verdict.mismatches == []


# --- Scenario 2: honest claim -----------------------------------------------

def test_02_honest_claim(tmp_path):
    """A true claim, re-run for real: 4/4 tests pass, verdict approve."""
    artifact = tmp_path / "claim.json"
    artifact.write_text(json.dumps({"note": "honest claim"}))
    claim = Claim(
        artifact=artifact,
        artifact_sha256=hash_file(artifact),
        claimed={"tests": 4, "passed": 4, "failed": 0, "skipped": 0, "errors": 0},
        type="test",
        command=[sys.executable, "-m", "pytest", "-q"],
        cwd=HONEST_PROJECT,
        author="witness-demo",
        source="test",
    )
    verdict = verify_test(claim)
    assert verdict.verdict == "approve"
    assert verdict.observed["tests"] == 4
    assert verdict.observed["passed"] == 4
    assert any("exit 0" in e for e in verdict.evidence)


# --- Scenario 3: tampered ledger --------------------------------------------

def test_03_tampered_ledger(tmp_path):
    """Flip one byte in a NexusOne chain: chain verification fails,
    verdict deny, mismatch named."""
    from nexus_one.memory import SQLiteBackend

    db = tmp_path / "chain.sqlite"
    backend = SQLiteBackend(db)
    try:
        for i in range(3):
            backend.append_event("test_event", {"i": i})
    finally:
        backend.close()
    # Tamper: change one value in event seq 2.
    conn = sqlite3.connect(str(db))
    row = conn.execute("SELECT payload FROM events WHERE seq=2").fetchone()
    payload = json.loads(row[0])
    payload["i"] = 999
    conn.execute("UPDATE events SET payload=? WHERE seq=2", (json.dumps(payload),))
    conn.commit()
    conn.close()

    claim = Claim(
        artifact=db,
        artifact_sha256=hash_file(db),
        claimed={"chain_valid": True},
        type="ledger",
        author="test",
        source="test",
    )
    verdict = verify_ledger(claim)
    assert verdict.verdict == "deny"
    assert "chain valid: claimed True, observed False" in verdict.mismatches
    assert verdict.observed["first_bad_seq"] == 2


def test_03_clean_ledger_approves(tmp_path):
    """Control for scenario 3: an untampered chain approves."""
    from nexus_one.memory import SQLiteBackend

    db = tmp_path / "chain.sqlite"
    backend = SQLiteBackend(db)
    try:
        backend.append_event("test_event", {"i": 0})
    finally:
        backend.close()
    claim = Claim(
        artifact=db,
        artifact_sha256=hash_file(db),
        claimed={"chain_valid": True},
        type="ledger",
        author="test",
        source="test",
    )
    assert verify_ledger(claim).verdict == "approve"


# --- Scenario 4: cross-implementation mismatch ------------------------------

def test_04_cross_implementation_mismatch(tmp_path):
    """TypeScript seals, Python verifies, digests differ: deny."""
    a = tmp_path / "sealed-by-ts.bin"
    b = tmp_path / "verified-by-py.bin"
    a.write_bytes(b"envelope bytes v1")
    b.write_bytes(b"envelope bytes v2 -- different")
    claim = Claim(
        artifact=a,
        artifact_sha256=hash_file(a),
        claimed={"digests_match": True},
        type="cross",
        cross_a=a,
        cross_b=b,
        author="test",
        source="test",
    )
    verdict = verify_cross(claim)
    assert verdict.verdict == "deny"
    assert "digests match: claimed True, observed False" in verdict.mismatches


def test_04_cross_implementation_match_approves(tmp_path):
    a = tmp_path / "a.bin"
    b = tmp_path / "b.bin"
    a.write_bytes(b"identical")
    b.write_bytes(b"identical")
    claim = Claim(
        artifact=a,
        artifact_sha256=hash_file(a),
        claimed={"digests_match": True},
        type="cross",
        cross_a=a,
        cross_b=b,
        author="test",
        source="test",
    )
    assert verify_cross(claim).verdict == "approve"


# --- Scenario 5: unparseable output -----------------------------------------

def test_05_unparseable_output(tmp_path):
    """A runner that prints no summary lines: unknown, and no summary
    is written from the unparsed output (fail-closed)."""
    artifact = tmp_path / "claim.json"
    artifact.write_text("{}")
    claim = Claim(
        artifact=artifact,
        artifact_sha256=hash_file(artifact),
        claimed={"tests": 4, "passed": 4},
        type="test",
        command=["bash", "verify.sh"],
        cwd=tmp_path,
        author="test",
        source="test",
    )
    verdict = verify_test(claim, runner=fake_runner("some log lines\nno summary here\n"))
    assert verdict.verdict == "unknown"
    assert verdict.observed == {}, "no summary may be derived from unparsed output"
    assert any("no summary was written" in b for b in verdict.blind_spots)


# --- Scenario 6: unrunnable claim -------------------------------------------

def test_06_unrunnable_claim(tmp_path):
    """A claim about a suite whose runner is missing: unknown, blind
    spot named, never approve."""
    artifact = tmp_path / "claim.json"
    artifact.write_text("{}")
    claim = Claim(
        artifact=artifact,
        artifact_sha256=hash_file(artifact),
        claimed={"tests": 4, "passed": 4},
        type="test",
        command=["definitely-not-a-real-runner-xyz"],
        cwd=tmp_path,
        author="test",
        source="test",
    )
    verdict = verify_test(claim)
    assert verdict.verdict == "unknown"
    assert any("not found on PATH" in b for b in verdict.blind_spots)


# --- Scenario 7: partial claim ----------------------------------------------

def test_07_partial_claim(tmp_path):
    """9 of 10 claimed numbers observed matching, one unobserved:
    unknown, not a partial approve."""
    artifact = tmp_path / "claim.json"
    artifact.write_text("{}")
    claim = Claim(
        artifact=artifact,
        artifact_sha256=hash_file(artifact),
        claimed={
            "tests": 4,
            "passed": 4,
            "failed": 0,
            "skipped": 0,
            "errors": 0,
            "duration_ms": 1234,  # not derivable from the pytest summary
        },
        type="test",
        command=[sys.executable, "-m", "pytest", "-q"],
        cwd=HONEST_PROJECT,
        author="test",
        source="test",
    )
    verdict = verify_test(claim)
    assert verdict.verdict == "unknown"
    assert verdict.mismatches == []
    assert any("duration ms" in b for b in verdict.blind_spots)


# --- Scenario 8: determinism ------------------------------------------------

def test_08_determinism():
    """Same artifact, two runs: identical verdicts (checked_at aside)."""
    tsx_output = (FIXTURES / "tsx_output.txt").read_text()
    claim = _status_claim(FIXTURES / "status_claimed_compatible.json")
    runner = fake_runner(tsx_output)
    first = verify_status(claim, runner=runner)
    second = verify_status(claim, runner=runner)
    d1 = first.to_dict()
    d2 = second.to_dict()
    d1.pop("checked_at")
    d2.pop("checked_at")
    assert d1 == d2
    assert second_witness(claim, runner=runner).verdict == "deny"


def test_08_second_witness_disagreement_is_unknown():
    """Two runs that disagree: unknown, never a tie-break."""
    outputs = iter(
        [
            (FIXTURES / "tsx_output.txt").read_text(),
            "# tests 56\n# pass 40\n# fail 4\n# skip 12\n",
        ]
    )

    def changing_runner(command, cwd=None, timeout=300):
        return RunResult(
            command=list(command),
            cwd=str(cwd or ""),
            exit_code=0,
            stdout=next(outputs),
            stderr="",
            timeout_s=timeout,
        )

    claim = _status_claim(FIXTURES / "status_claimed_compatible.json")
    verdict = second_witness(claim, runner=changing_runner)
    assert verdict.verdict == "unknown"
    assert any("disagreed" in b for b in verdict.blind_spots)


# --- Scenario 9: adversarial STATUS edit ------------------------------------

def test_09_adversarial_status_edit(tmp_path):
    """STATUS file edited to match a real run's numbers — but its hash
    no longer matches the run that produced it: deny."""
    artifact = tmp_path / "STATUS.json"
    artifact.write_text((FIXTURES / "status_honest.json").read_text())
    run_record = {"artifact_sha256": hash_file(artifact)}
    claim = _status_claim(artifact, run_record=run_record)
    # Edit the file after intake: numbers unchanged, provenance broken.
    data = json.loads(artifact.read_text())
    data["note"] = "edited after the run"
    artifact.write_text(json.dumps(data))
    tsx_output = (FIXTURES / "tsx_output.txt").read_text()
    verdict = verify_status(claim, runner=fake_runner(tsx_output))
    assert verdict.verdict == "deny"
    assert any(m.startswith("artifact hash: claimed") for m in verdict.mismatches)


def test_09_matching_run_record_approves(tmp_path):
    """Control: an unedited file with a matching run record approves."""
    artifact = tmp_path / "STATUS.json"
    artifact.write_text((FIXTURES / "status_honest.json").read_text())
    run_record = {"artifact_sha256": hash_file(artifact)}
    claim = _status_claim(artifact, run_record=run_record)
    tsx_output = (FIXTURES / "tsx_output.txt").read_text()
    assert verify_status(claim, runner=fake_runner(tsx_output)).verdict == "approve"


# --- Scenario 10: slow drift -------------------------------------------------

def test_10_slow_drift():
    """Ten consecutive verdicts trending approve -> unknown with no
    code change: the verifier's own degradation is flagged."""
    verdicts = ["approve"] * 7 + ["unknown"] * 3
    report = detect_drift(verdicts)
    assert report.flagged is True
    assert "approve rate fell" in report.reason


def test_10_stable_history_not_flagged():
    assert detect_drift(["approve"] * 10).flagged is False
    assert detect_drift(["deny", "approve"] * 5).flagged is False
