"""Seal a verdict: append it as a NexusOne ledger event.

Every verdict Witness OS issues is a ledger event (design section 5,
step 5). NexusOne is imported read-only via sys.path — this package
never modifies it. The append is FAIL-SOFT: if the ledger is
unavailable, the verdict is still reported and the failure is
named; a ledger problem must never suppress a verdict.

Backend selection: the NexusOne SQLiteBackend is PRIMARY. Only if
that import fails does the vendored stdlib-only copy in
witness/sqlite_backend.py engage (same events schema and hash
recipe, so either backend's chain verifies under ledger_audit).
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict, List, Tuple

from witness.verdict import Verdict

_NEXUSONE_HOME = Path.home() / "workspace" / "NexusOne"
# Standing verdict ledger: user-local, outside any repo, so Angela
# can read every verdict any time (`witness verdicts`). Overridable
# per run with --ledger (e.g. the approval-gate ledger path), and
# skipped with --no-ledger / --no-standing-ledger.
_STANDING_LEDGER = Path.home() / ".local" / "share" / "witness-os" / "verdicts.sqlite"
_DEFAULT_LEDGER = _STANDING_LEDGER


def default_ledger_path() -> Path:
    return _DEFAULT_LEDGER


def standing_ledger_path() -> Path:
    """The default standing ledger location (user-local)."""
    return _STANDING_LEDGER


def _load_backend_class():
    """Load the ledger backend class: NexusOne first, vendored fallback.

    Raises only if neither backend can be imported.
    """
    try:
        if str(_NEXUSONE_HOME) not in sys.path:
            sys.path.insert(0, str(_NEXUSONE_HOME))
        from nexus_one.memory import SQLiteBackend

        return SQLiteBackend
    except ImportError:
        # NexusOne unavailable: fall back to the vendored stdlib-only
        # copy (same schema and hash recipe). Any other import error
        # is a real failure, not a missing NexusOne, so it propagates.
        from witness.sqlite_backend import SQLiteBackend

        return SQLiteBackend


def append_verdict(
    verdict: Verdict,
    ledger_path: str | Path | None = None,
    *,
    provenance: dict | None = None,
) -> Tuple[bool, str]:
    """Append a verdict event to a NexusOne SQLite ledger.

    Returns (ok, detail): ok=True with the event id, or ok=False
    with the reason. Never raises for ledger problems.
    """
    path = Path(ledger_path) if ledger_path is not None else _DEFAULT_LEDGER
    try:
        SQLiteBackend = _load_backend_class()
    except Exception as exc:  # pragma: no cover - import failure path
        return False, f"ledger unavailable: could not import ledger backend ({exc})"
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        backend = SQLiteBackend(path)
        try:
            payload = {"verdict": verdict.to_dict()}
            if provenance:
                payload["provenance"] = provenance
            event = backend.append_event("witness_verdict", payload)
            return True, f"appended event seq {event.seq} to {path}"
        finally:
            backend.close()
    except Exception as exc:
        return False, f"ledger unavailable: {exc}"


def read_verdicts(
    ledger_path: str | Path | None = None,
) -> Tuple[List[Dict[str, Any]], bool]:
    """Read the standing ledger: (verdict events, chain valid).

    Each event is the stored event dict with its seq, timestamp,
    and payload ({"verdict": ..., "provenance": ...}). Raises
    FileNotFoundError when the ledger file does not exist yet —
    no verdicts have been sealed — and propagates other errors
    (a corrupt ledger is a finding, not an empty list).
    """
    path = Path(ledger_path) if ledger_path is not None else _DEFAULT_LEDGER
    if not path.exists():
        raise FileNotFoundError(f"no verdict ledger yet: {path}")
    SQLiteBackend = _load_backend_class()
    backend = SQLiteBackend(path)
    try:
        events: List[Dict[str, Any]] = [
            event.to_dict() for event in backend.replay()
        ]
        return events, backend.verify_chain()
    finally:
        backend.close()
