"""Witness OS v1 CLI.

    witness <artifact> [--claim CLAIM.json] [--type status|test|ledger|cross]
            [--command "python -m pytest -q"] [--cwd DIR] [--author NAME]
            [--a PATH --b PATH] [--ledger PATH | --no-ledger]
            [--json] [--timeout SECONDS] [--second-witness]
            [--clean-checkout] [--isolated]
    witness verdicts [--ledger PATH] [--limit N] [--verdict V] [--json]
    witness attest --verdict V.json --release-check C.json --approval A.json
            --config-sha256 HEX [--out FILE] [--allow-non-releasable] [--sign]
    witness verify-attestation FILE [--config-sha256 HEX]
            [--registry FILE] [--require-trusted]
    witness identity-init [--label NAME]   (distinct witness-os key ceremony, local only)

Prints a human-readable report and the verdict JSON. Exit code:
0 = a verdict was produced (approve, deny, or unknown — a deny is a
finding for a human, not a failure); 2 = the witness itself errored
(artifact missing, claim malformed, no re-run command, or isolation
requested but unavailable on this host).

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
from witness.attestation import AttestationError, build_attestation, verify_attestation
from witness.local_identity import (IdentityError, IdentityUnavailableError,
                                    default_registry_path, ensure_local_identity,
                                    load_identity, load_registry)
from witness.intake import Claim, hash_file, load_claim_file, load_status_claim
from witness.ledger import (
    append_verdict,
    default_ledger_path,
    read_verdicts,
    standing_ledger_path,
)
from witness.runner import detect_command, isolation_available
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
    p.add_argument("--ledger", help="verdict ledger path (default: the standing ledger ~/.local/share/witness-os/verdicts.sqlite)")
    p.add_argument("--no-ledger", dest="no_ledger", action="store_true", help="do not append the verdict to a ledger")
    p.add_argument(
        "--no-standing-ledger",
        dest="no_ledger",
        action="store_true",
        help="same as --no-ledger: do not append the verdict to the standing ledger",
    )
    p.add_argument("--json", action="store_true", help="print only the verdict JSON")
    p.add_argument("--timeout", type=int, default=300, help="re-run timeout in seconds")
    p.add_argument(
        "--second-witness",
        action="store_true",
        help="run verify() twice; disagreement is unknown, not a tie-break",
    )
    p.add_argument(
        "--clean-checkout",
        action="store_true",
        help="re-run in a clean checkout (git worktree at HEAD, else a temp copy) instead of the provided directory",
    )
    p.add_argument(
        "--isolated",
        action="store_true",
        help="re-run under bubblewrap with no network and no access to the real home (synthetic HOME, allowlisted runtime); exits 2 when bwrap is unavailable",
    )
    p.add_argument("--version", action="version", version=f"witness-os {__version__}")
    return p


def _verdicts_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="witness verdicts",
        description=(
            "Read the standing verdict ledger: every verdict Witness OS "
            "has sealed, newest first, with the hash-chain check."
        ),
    )
    p.add_argument(
        "--ledger",
        help="ledger path (default: the standing ledger ~/.local/share/witness-os/verdicts.sqlite)",
    )
    p.add_argument("--limit", type=int, default=20, help="how many verdicts to show (default 20)")
    p.add_argument(
        "--verdict",
        choices=["approve", "deny", "unknown"],
        help="show only verdicts with this outcome",
    )
    p.add_argument("--json", action="store_true", help="print the verdict events as JSON")
    return p


def _main_verdicts(argv: List[str]) -> int:
    """`witness verdicts`: read the standing ledger Angela can check any time."""
    args = _verdicts_parser().parse_args(argv)
    ledger = Path(args.ledger) if args.ledger else standing_ledger_path()
    try:
        events, chain_ok = read_verdicts(ledger)
    except FileNotFoundError:
        print(f"no verdicts recorded yet — no ledger at {ledger}")
        return 0
    except Exception as exc:
        print(f"witness verdicts: error: cannot read ledger {ledger}: {exc}", file=sys.stderr)
        return 2
    verdicts = [e for e in events if e["type"] == "witness_verdict"]
    if args.verdict:
        verdicts = [e for e in verdicts if e["payload"].get("verdict", {}).get("verdict") == args.verdict]
    verdicts.reverse()  # newest first
    shown = verdicts[: args.limit] if args.limit and args.limit > 0 else verdicts
    if args.json:
        print(json.dumps(shown, indent=2, sort_keys=True))
        return 0
    print(f"standing verdict ledger: {ledger}")
    print(f"hash chain valid: {chain_ok} ({len(events)} events)")
    if not chain_ok:
        print("WARNING: the ledger hash chain does not verify — later tampering is possible.")
    if not shown:
        print("no verdicts match.")
        return 0
    for event in shown:
        payload = event["payload"]
        v = payload.get("verdict", {})
        prov = payload.get("provenance", {})
        checkout = prov.get("checkout", {})
        mode = checkout.get("mode", "in-place")
        head = f" head={str(checkout['head'])[:12]}…" if checkout.get("head") else ""
        mismatches = v.get("mismatches") or []
        print(
            f"#{event['seq']} {event['timestamp']} "
            f"{str(v.get('verdict', '?')).upper():7} "
            f"artifact={str(v.get('claim', {}).get('artifact', ''))[:12]}… "
            f"mode={mode}{head} mismatches={len(mismatches)}"
        )
        for m in mismatches:
            print(f"    - {m}")
    return 0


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


def _load_json_object(path: str, label: str) -> dict:
    data = json.loads(Path(path).read_text())
    if not isinstance(data, dict):
        raise ValueError(f"{label} file must contain a JSON object: {path}")
    return data


def _main_attest(argv: List[str]) -> int:
    """`witness attest`: export an offline attestation (unsigned v1,
    or signed v2 with --sign using the local witness-os identity)."""
    p = argparse.ArgumentParser(
        prog="witness attest",
        description=(
            "Export a Witness verdict + Release OS check + human approval "
            "as an in-toto/SLSA-shaped attestation: unsigned v1 by "
            "default, signed v2 with --sign (local Ed25519 key outside "
            "any repo). No transparency log, no network."
        ),
    )
    p.add_argument("--verdict", required=True, help="Witness verdict JSON file")
    p.add_argument("--release-check", required=True, help="Release OS check report JSON file")
    p.add_argument("--approval", required=True, help="human approval record JSON file")
    p.add_argument("--config-sha256", required=True, help="exact release config sha-256")
    p.add_argument("--out", help="write attestation JSON here instead of stdout")
    p.add_argument("--exported-at", help="export timestamp (ISO-8601; default: now)")
    p.add_argument("--max-age-seconds", type=float, default=3600)
    p.add_argument(
        "--allow-non-releasable",
        action="store_true",
        help="export deny/unknown/stale/blocked evidence as explicitly non-releasable",
    )
    p.add_argument("--sign", action="store_true",
                   help="sign as v2 with the distinct local identity (~/.config/witness-os/; legacy spike-d refused, SEC-025)")
    p.add_argument("--signer-label", default="local-operator")
    args = p.parse_args(argv)
    try:
        signer = load_identity(args.signer_label) if args.sign else None
        attestation = build_attestation(
            _load_json_object(args.verdict, "verdict"),
            _load_json_object(args.release_check, "release check"),
            _load_json_object(args.approval, "approval"),
            config_sha256=args.config_sha256,
            exported_at=args.exported_at,
            max_age_seconds=args.max_age_seconds,
            require_releasable=not args.allow_non_releasable,
            signer=signer,
        )
    except (OSError, ValueError, AttestationError, IdentityError,
            IdentityUnavailableError) as exc:
        print(f"witness attest: error: {exc}", file=sys.stderr)
        return 2
    text = json.dumps(attestation, indent=2, sort_keys=True)
    if args.out:
        Path(args.out).write_text(text + "\n")
        mode = "signed v2" if args.sign else "unsigned v1"
        print(f"attestation written to {args.out} (releasable: {attestation['predicate']['releasable']}, {mode})")
    else:
        print(text)
    return 0


def _main_verify_attestation(argv: List[str]) -> int:
    """`witness verify-attestation`: offline consistency + signature check."""
    p = argparse.ArgumentParser(
        prog="witness verify-attestation",
        description=(
            "Verify an attestation offline (unsigned v1 or signed v2): "
            "digest, timestamps, and releasable flag must all agree with "
            "the embedded evidence. Exit 0 = valid and releasable, "
            "1 = invalid or non-releasable, 2 = unreadable."
        ),
    )
    p.add_argument("attestation", help="attestation JSON file")
    p.add_argument("--config-sha256", help="expected exact release config sha-256")
    p.add_argument("--registry", help="public-key registry JSON "
                   "(default: ~/.config/witness-os/registry.json if present; legacy spike-d refused, SEC-025)")
    p.add_argument("--require-trusted", action="store_true",
                   help="fail unless signatureMode is signed-trusted")
    args = p.parse_args(argv)
    try:
        data = _load_json_object(args.attestation, "attestation")
        registry = load_registry(args.registry) if args.registry else (
            load_registry() if default_registry_path().exists() else None)
        result = verify_attestation(
            data, expected_config_sha256=args.config_sha256,
            trusted_registry=registry,
            require_trusted_signature=args.require_trusted)
    except (OSError, ValueError, IdentityError, IdentityUnavailableError) as exc:
        print(f"witness verify-attestation: error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["valid"] and result["releasable"] else 1


def _main_identity_init(argv: List[str]) -> int:
    """`witness identity-init`: explicit witness-os key ceremony.

    Mints a fresh distinct ~/.config/witness-os/identity.key (600,
    dir 700) and registers the public key in
    ~/.config/witness-os/registry.json, or loads the existing
    witness-os key untouched. The legacy shared ~/.config/spike-d/
    identity is refused, never copied (SEC-025). Prints only the
    public fingerprint — never key material.
    """
    p = argparse.ArgumentParser(prog="witness identity-init")
    p.add_argument("--label", default="local-operator")
    args = p.parse_args(argv)
    try:
        identity = ensure_local_identity(args.label)
    except (OSError, IdentityError, IdentityUnavailableError) as exc:
        print(f"witness identity-init: error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps({
        "label": args.label,
        "fingerprint": identity.fingerprint,
        "fingerprintShort": identity.fingerprint[:16],
        "registry": str(default_registry_path()),
        "note": "private key stays outside any repo; signature proves "
                "key-holder approval, not legal identity",
    }, indent=2, sort_keys=True))
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    if argv is None:
        argv = sys.argv[1:]
    if argv and argv[0] == "verdicts":
        return _main_verdicts(argv[1:])
    if argv and argv[0] == "attest":
        return _main_attest(argv[1:])
    if argv and argv[0] == "identity-init":
        return _main_identity_init(argv[1:])
    if argv and argv[0] == "verify-attestation":
        return _main_verify_attestation(argv[1:])
    args = build_parser().parse_args(argv)
    if args.isolated and not isolation_available():
        print(
            "witness: error: --isolated requested but network isolation "
            "is unavailable on this host: bubblewrap (bwrap) was not "
            "found on PATH. The re-run was not started — a flag that "
            "claims isolation it cannot enforce is worse than no flag.",
            file=sys.stderr,
        )
        return 2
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
            second_witness(
                claim,
                timeout=args.timeout,
                clean_checkout=args.clean_checkout,
                isolated=args.isolated,
            )
            if args.second_witness
            else verify(
                claim,
                timeout=args.timeout,
                clean_checkout=args.clean_checkout,
                isolated=args.isolated,
            )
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
