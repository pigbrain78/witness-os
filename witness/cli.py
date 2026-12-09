"""Witness OS v1 CLI.

    witness <artifact> [--claim CLAIM.json] [--type status|test|ledger|cross]
            [--command "python -m pytest -q"] [--cwd DIR] [--author NAME]
            [--a PATH --b PATH] [--ledger PATH | --no-ledger]
            [--json] [--timeout SECONDS] [--second-witness]

Prints a human-readable report and the verdict JSON. Exit code:
0 = a verdict was produced (approve, deny, or unknown — a deny is a
finding for a human, not a failure); 2 = the witness itself errored
(artifact missing, claim malformed, no re-run command).

The artifact is hashed at intake, before anything runs.
"""

from __future__ import annotations

import argparse
import json
import shlex
import sys
from pathlib import Path
from typing import List, Optional

from witness import __version__
from witness.intake import Claim, hash_file, load_claim_file, load_status_claim
from witness.ledger import append_verdict, default_ledger_path
from witness.runner import detect_command
from witness.verdict import Verdict, render_report
from witness.witness import second_witness, verify


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="witness",
        description=(
            "Witness OS v1 — re-run the work, re-derive every count from "
            "observed output, report approve / deny / unknown with evidence."
        ),
    )
    p.add_argument("artifact", help="the artifact the claim is about")
    p.add_argument("--claim", help="claim JSON file (see README.md)")
    p.add_argument(
        "--type",
        choices=["status", "test", "ledger", "cross"],
        help="claim type (default: status for a .json artifact, else test)",
    )
    p.add_argument(
        "--command",
        help='re-run command, e.g. "python -m pytest -q" (auto-detected if omitted)',
    )
    p.add_argument("--cwd", help="directory the re-run command runs in")
    p.add_argument("--author", help="claimed author (claimed, never proven)")
    p.add_argument("--claimed", help="claimed numbers as a JSON object string")
    p.add_argument("--a", dest="cross_a", help="cross claim: first artifact")
    p.add_argument("--b", dest="cross_b", help="cross claim: second artifact")
    p.add_argument("--ledger", help="verdict ledger path (default: verdicts.sqlite)")
    p.add_argument("--no-ledger", action="store_true", help="do not append the verdict to a ledger")
    p.add_argument("--json", action="store_true", help="print only the verdict JSON")
    p.add_argument("--timeout", type=int, default=300, help="re-run timeout in seconds")
    p.add_argument(
        "--second-witness",
        action="store_true",
        help="run verify() twice; disagreement is unknown, not a tie-break",
    )
    p.add_argument("--version", action="version", version=f"witness-os {__version__}")
    return p


def _build_claim(args: argparse.Namespace) -> Claim:
    artifact = Path(args.artifact)
    if not artifact.exists():
        raise FileNotFoundError(f"artifact not found: {artifact}")
    if args.claim:
        claim = load_claim_file(artifact, args.claim)
    else:
        claim_type = args.type
        if claim_type is None:
            claim_type = "status" if artifact.suffix == ".json" else "test"
        if claim_type == "status":
            claim = load_status_claim(
                artifact,
                author=args.author,
                command=shlex.split(args.command) if args.command else None,
                cwd=args.cwd,
            )
        else:
            claimed = json.loads(args.claimed) if args.claimed else {}
            if not isinstance(claimed, dict):
                raise ValueError("--claimed must be a JSON object")
            claim = Claim(
                artifact=artifact,
                artifact_sha256=hash_file(artifact),
                claimed=claimed,
                type=claim_type,
                command=shlex.split(args.command) if args.command else None,
                cwd=Path(args.cwd) if args.cwd else artifact.parent,
                author=args.author,
                source=str(artifact),
                cross_a=Path(args.cross_a) if args.cross_a else None,
                cross_b=Path(args.cross_b) if args.cross_b else None,
            )
            from datetime import datetime, timezone

            claim.arrived_at = datetime.now(timezone.utc).isoformat()
    # Flags override the claim file where given.
    if args.author:
        claim.author = args.author
    if args.command:
        claim.command = shlex.split(args.command)
    if args.cwd:
        claim.cwd = Path(args.cwd)
    if args.cross_a:
        claim.cross_a = Path(args.cross_a)
    if args.cross_b:
        claim.cross_b = Path(args.cross_b)
    if claim.type in ("status", "test") and claim.command is None:
        detected = detect_command(claim.cwd or artifact.parent)
        if detected is not None:
            claim.command = detected
    return claim


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        claim = _build_claim(args)
    except (FileNotFoundError, ValueError, json.JSONDecodeError) as exc:
        print(f"witness: error: {exc}", file=sys.stderr)
        return 2
    if claim.type in ("status", "test") and claim.command is None:
        print(
            "witness: error: no re-run command given and none could be "
            f"detected in {claim.cwd}; pass --command",
            file=sys.stderr,
        )
        return 2
    if claim.type == "cross" and (claim.cross_a is None or claim.cross_b is None):
        print("witness: error: cross claims need --a and --b", file=sys.stderr)
        return 2

    try:
        verdict: Verdict = (
            second_witness(claim, timeout=args.timeout)
            if args.second_witness
            else verify(claim, timeout=args.timeout)
        )
    except ValueError as exc:
        # e.g. validate_command refusing an inline-code re-run
        # command: the witness itself errored, exit 2.
        print(f"witness: error: {exc}", file=sys.stderr)
        return 2

    ledger_note = ""
    if not args.no_ledger:
        ok, detail = append_verdict(
            verdict,
            args.ledger,
            provenance=claim.provenance(),
        )
        ledger_note = f"ledger: {detail}" if ok else f"ledger: {detail} — verdict still reported"
    else:
        ledger_note = "ledger: skipped (--no-ledger)"

    if args.json:
        print(verdict.to_json())
    else:
        print(render_report(verdict, artifact_path=str(claim.artifact), provenance=claim.provenance()))
        print()
        print(ledger_note)
        print()
        print(verdict.to_json())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
