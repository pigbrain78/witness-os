"""Witness OS v1 demo.

Exercises three verdicts and seals them in a temporary NexusOne
ledger — nothing is written to the repo except stdout:

1. Honest claim (approve): the fixture suite is re-run for real,
   4/4 tests pass, claimed numbers match observed.
2. Founding regression (deny): the governance suite's buggy status
   generator output + a STATUS.json claiming PRODUCTION_COMPATIBLE
   with 12 vectors executed. Witness OS re-derives 0 executed.
3. Unrunnable claim (unknown): the suite's runner is missing.

Exit code 0: a deny or unknown is a finding, not a demo failure.
"""

from __future__ import annotations

import json
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path.home() / "workspace" / "NexusOne"))

from witness.drift import detect_drift
from witness.intake import Claim, hash_file, load_status_claim
from witness.ledger import append_verdict
from witness.runner import RunResult
from witness.verdict import render_report
from witness.witness import verify_status, verify_test

FIXTURES = ROOT / "fixtures"


def _fake_tsx_runner(output: str):
    def _run(command, cwd=None, timeout=300):
        return RunResult(
            command=list(command), cwd=str(cwd or ""), exit_code=0,
            stdout=output, stderr="", timeout_s=timeout,
        )

    return _run


def main() -> int:
    print("Witness OS v1 — demo\n")
    ledger_dir = Path(tempfile.mkdtemp(prefix="witness-demo-"))
    ledger_path = ledger_dir / "verdicts.sqlite"
    verdicts = []

    # 1. Honest claim: re-run the fixture suite for real.
    artifact = ledger_dir / "claim-honest.json"
    artifact.write_text(json.dumps({"note": "honest claim"}))
    honest = Claim(
        artifact=artifact,
        artifact_sha256=hash_file(artifact),
        claimed={"tests": 4, "passed": 4, "failed": 0, "skipped": 0, "errors": 0},
        type="test",
        command=[sys.executable, "-m", "pytest", "-q"],
        cwd=FIXTURES / "honest_project",
        author="witness-demo",
        source="demo",
        arrived_at=datetime.now(timezone.utc).isoformat(),
    )
    v1 = verify_test(honest)
    verdicts.append(v1)
    print("--- 1. honest claim ---")
    print(render_report(v1, artifact_path=str(artifact), provenance=honest.provenance()))
    print()

    # 2. Founding regression: buggy generator output + false STATUS.json.
    tsx_output = (FIXTURES / "tsx_output.txt").read_text()
    claim = load_status_claim(
        FIXTURES / "status_claimed_compatible.json",
        author="trace-governance",
        command=["bash", "verify.sh"],
    )
    v2 = verify_status(claim, runner=_fake_tsx_runner(tsx_output))
    verdicts.append(v2)
    print("--- 2. founding regression ---")
    print(render_report(v2, artifact_path=str(claim.artifact), provenance=claim.provenance()))
    print()

    # 3. Unrunnable claim: the runner is missing.
    missing = Claim(
        artifact=artifact,
        artifact_sha256=hash_file(artifact),
        claimed={"tests": 4, "passed": 4},
        type="test",
        command=["definitely-not-a-real-runner-xyz"],
        cwd=FIXTURES / "honest_project",
        author="witness-demo",
        source="demo",
        arrived_at=datetime.now(timezone.utc).isoformat(),
    )
    v3 = verify_test(missing)
    verdicts.append(v3)
    print("--- 3. unrunnable claim ---")
    print(render_report(v3, artifact_path=str(artifact), provenance=missing.provenance()))
    print()

    # Seal all three verdicts in a temporary ledger and verify the chain.
    print("--- ledger ---")
    for v in verdicts:
        ok, detail = append_verdict(v, ledger_path)
        print(f"  {detail}")
        assert ok, "demo ledger append must succeed"
    from nexus_one.memory import SQLiteBackend

    backend = SQLiteBackend(ledger_path)
    try:
        print(f"  chain valid: {backend.verify_chain()}, events: {len(backend.replay())}")
        assert backend.verify_chain()
    finally:
        backend.close()

    # Who watches the witness: no drift in three verdicts.
    history = [v.verdict for v in verdicts]
    drift = detect_drift(history)
    print(f"  drift check over {len(history)} verdicts: flagged={drift.flagged} ({drift.reason})")
    print()
    print(f"demo verdicts: {[v.verdict for v in verdicts]}")
    print("demo complete — exit 0")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
