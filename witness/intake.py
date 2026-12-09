"""Claim intake: hash the artifact, record provenance.

The claim is evidence, not fact. Intake hashes the artifact before
anything is run (the re-runner never runs an artifact it has not
hashed first) and records where the claim came from, when it arrived,
who it claims as author, and which numbers it claims.

Provenance is recorded in the intake record. It is NOT part of the
verdict JSON (design section 5 schema is exactly: verdict, claim,
observed, evidence, mismatches, blind_spots, checked_at, checker);
provenance travels with the ledger event instead.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional


def hash_file(path: str | Path) -> str:
    """SHA-256 of a file's bytes."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def hash_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class Claim:
    """A claim awaiting verification.

    artifact: path to the artifact the claim is about.
    artifact_sha256: hash taken at intake, before any re-run.
    claimed: numbers the claim asserts, field by field.
    not_checked: claimed fields this check cannot independently
        derive (e.g. constitutional counts from a summary-only run).
        Named in the verdict's blind spots, never silently dropped.
    type: "status" | "test" | "ledger" | "cross".
    command: the project's own test harness command to re-run
        (None for ledger/cross claims, which need no re-run).
    cwd: directory the command runs in.
    run_record: optional record from the run that produced the
        artifact, {"artifact_sha256": ...}; a hash mismatch is a
        deny (scenario 9).
    author: claimed author — claimed, never proven.
    source: where the claim came from (path, URL, channel).
    arrived_at: intake timestamp (UTC ISO-8601).
    vectors_total: status claims only — the number of production
        vectors the suite defines. A suite parameter, not a claimed
        result; taken from the claim file and named as a blind spot.
    cross_a / cross_b: cross claims only — the two artifacts whose
        digests must agree.
    producer_a / producer_b: cross claims only — which implementation
        produced each artifact (e.g. "envelope-ts", "envelope-py").
        When both are present and equal, agreement is not independent
        evidence (VerifyAgent finding); named in the blind spots.
    checkout: set by witness.verify() when the re-run used a
        checkout: {"mode": "clean-checkout" | "in-place", "path": ...,
        "head": ...}. Recorded in the ledger provenance, never in
        the verdict schema itself (the schema keys are exact).
    """

    artifact: Path
    artifact_sha256: str
    claimed: Dict[str, Any] = field(default_factory=dict)
    not_checked: Dict[str, Any] = field(default_factory=dict)
    type: str = "test"
    command: Optional[List[str]] = None
    cwd: Optional[Path] = None
    run_record: Optional[Dict[str, Any]] = None
    author: Optional[str] = None
    source: str = ""
    arrived_at: str = ""
    vectors_total: Optional[int] = None
    cross_a: Optional[Path] = None
    cross_b: Optional[Path] = None
    producer_a: Optional[str] = None
    producer_b: Optional[str] = None
    checkout: Optional[Dict[str, Any]] = None

    def provenance(self) -> Dict[str, Any]:
        """Intake record: what arrived, from where, when. Not a fact."""
        record = {
            "artifact": str(self.artifact),
            "artifact_sha256": self.artifact_sha256,
            "author": self.author,
            "source": self.source,
            "arrived_at": self.arrived_at,
            "type": self.type,
        }
        if self.checkout is not None:
            record["checkout"] = dict(self.checkout)
        return record


# --- STATUS.json extraction -------------------------------------------------
# Witness OS's claim format for a status artifact. Claimed numbers the
# verifier can derive from runner output are compared; claimed numbers
# it cannot derive from a summary-only run (constitutional counts: the
# runner output does not separate constitutional from production tests)
# go to not_checked and are named in the blind spots.

_COMPARABLE_STATUS_FIELDS = (
    "vectors_executed",
    "vectors_skipped",
    "vectors_failed",
    "production_compatibility",
)


def extract_status_claims(data: Dict[str, Any]) -> tuple[Dict[str, Any], Dict[str, Any]]:
    """Split a STATUS.json dict into comparable claims and not-checked.

    vectors_total is a suite parameter (the number of production vectors
    the suite defines); it is returned separately by load_status_claim.
    """
    claimed: Dict[str, Any] = {}
    not_checked: Dict[str, Any] = {}
    for key, value in data.items():
        if key in _COMPARABLE_STATUS_FIELDS:
            claimed[key] = value
        elif key == "vectors_total":
            continue  # suite parameter, handled by the caller
        else:
            not_checked[key] = value
    return claimed, not_checked


def load_status_claim(
    artifact: str | Path,
    *,
    author: Optional[str] = None,
    source: str = "",
    command: Optional[List[str]] = None,
    cwd: Optional[str | Path] = None,
    run_record: Optional[Dict[str, Any]] = None,
) -> Claim:
    """Build a status claim from a STATUS.json artifact.

    Raises FileNotFoundError if the artifact is missing, ValueError if
    it is not a JSON object.
    """
    path = Path(artifact)
    if not path.exists():
        raise FileNotFoundError(f"artifact not found: {path}")
    data = json.loads(path.read_text())
    if not isinstance(data, dict):
        raise ValueError(f"status artifact is not a JSON object: {path}")
    claimed, not_checked = extract_status_claims(data)
    vectors_total = data.get("vectors_total")
    if vectors_total is not None and not isinstance(vectors_total, int):
        raise ValueError(f"vectors_total must be an integer: {vectors_total!r}")
    return Claim(
        artifact=path,
        artifact_sha256=hash_file(path),
        claimed=claimed,
        not_checked=not_checked,
        type="status",
        command=command,
        cwd=Path(cwd) if cwd else path.parent,
        run_record=run_record,
        author=author,
        source=source or str(path),
        arrived_at=_now(),
        vectors_total=vectors_total,
    )


def load_claim_file(
    artifact: str | Path,
    claim_path: str | Path,
) -> Claim:
    """Build a claim from a claim JSON file plus the artifact.

    Claim file format (see README.md):
    {
      "author": "...", "type": "status|test|ledger|cross",
      "claimed": {...}, "command": [...], "cwd": "...",
      "vectors_total": 12,
      "run_record": {"artifact_sha256": "..."},
      "cross_a": "...", "cross_b": "...",
      "producer_a": "...", "producer_b": "..."
    }
    The artifact is hashed at intake, before anything runs.
    """
    path = Path(artifact)
    if not path.exists():
        raise FileNotFoundError(f"artifact not found: {path}")
    raw = json.loads(Path(claim_path).read_text())
    if not isinstance(raw, dict):
        raise ValueError(f"claim file is not a JSON object: {claim_path}")
    claim_type = raw.get("type", "test")
    if claim_type not in ("status", "test", "ledger", "cross"):
        raise ValueError(f"unknown claim type: {claim_type!r}")
    claimed = dict(raw.get("claimed", {}))
    not_checked: Dict[str, Any] = {}
    if claim_type == "status" and not claimed:
        # A status claim with no explicit claimed numbers: extract
        # them from the artifact itself (it is a STATUS.json).
        data = json.loads(path.read_text())
        if not isinstance(data, dict):
            raise ValueError(f"status artifact is not a JSON object: {path}")
        claimed, not_checked = extract_status_claims(data)
    return Claim(
        artifact=path,
        artifact_sha256=hash_file(path),
        claimed=claimed,
        not_checked=not_checked,
        type=claim_type,
        command=raw.get("command"),
        cwd=Path(raw["cwd"]) if raw.get("cwd") else path.parent,
        run_record=raw.get("run_record"),
        author=raw.get("author"),
        source=raw.get("source", str(path)),
        arrived_at=_now(),
        vectors_total=raw.get("vectors_total"),
        cross_a=Path(raw["cross_a"]) if raw.get("cross_a") else None,
        cross_b=Path(raw["cross_b"]) if raw.get("cross_b") else None,
        producer_a=raw.get("producer_a"),
        producer_b=raw.get("producer_b"),
    )
