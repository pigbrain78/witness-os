"""Hash-chained ledger audit, recomputed independently.

Witness OS does NOT trust a ledger library's own verify function:
it recomputes the chain itself from the stored events. Each event's
hash covers the previous event's hash plus the canonical JSON of the
event body (the NexusOne recipe: sha256 of
{"prev": prev_hash, "body": {event_id, timestamp, type, payload}}).

The audit names the FIRST bad event sequence number, so a tamper is
a named mismatch, not a vague "chain invalid".
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional

GENESIS_PREV = "0" * 64


def _canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)


def _hash_event(prev_hash: str, body: Dict[str, Any]) -> str:
    return hashlib.sha256(_canonical({"prev": prev_hash, "body": body}).encode()).hexdigest()


@dataclass
class AuditResult:
    ok: bool
    events: int
    first_bad_seq: Optional[int] = None
    detail: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "chain_valid": self.ok,
            "events": self.events,
            "first_bad_seq": self.first_bad_seq,
            "detail": self.detail,
        }


def audit_events(events: List[Dict[str, Any]]) -> AuditResult:
    """Audit an ordered list of event dicts.

    Each event needs: seq, event_id, timestamp, type, payload,
    prev_hash, event_hash. Checks linkage (prev_hash == previous
    event_hash), recomputes every event hash, and additionally
    rejects non-monotonic seq, missing fields, and non-dict payloads
    (a tamper that deletes or reorders rows is a deny, not a pass).
    """
    prev = GENESIS_PREV
    last_seq = 0
    for ev in events:
        seq = ev.get("seq")
        if seq is None or not isinstance(seq, int) or seq <= last_seq:
            return AuditResult(ok=False, events=len(events), first_bad_seq=seq, detail=f"event seq {seq}: sequence is not strictly increasing")
        last_seq = seq
        if not ev.get("event_id") or not ev.get("timestamp") or not ev.get("type"):
            return AuditResult(ok=False, events=len(events), first_bad_seq=seq, detail=f"event seq {seq}: missing event_id/timestamp/type")
        if not isinstance(ev.get("payload"), dict):
            return AuditResult(ok=False, events=len(events), first_bad_seq=seq, detail=f"event seq {seq}: payload is not a JSON object")
        body = {
            "event_id": ev.get("event_id"),
            "timestamp": ev.get("timestamp"),
            "type": ev.get("type"),
            "payload": ev.get("payload"),
        }
        if ev.get("prev_hash") != prev:
            return AuditResult(
                ok=False,
                events=len(events),
                first_bad_seq=seq,
                detail=f"event seq {seq}: prev_hash does not match previous event_hash",
            )
        if ev.get("event_hash") != _hash_event(prev, body):
            return AuditResult(
                ok=False,
                events=len(events),
                first_bad_seq=seq,
                detail=f"event seq {seq}: event_hash does not match recomputed hash",
            )
        prev = ev["event_hash"]
    return AuditResult(ok=True, events=len(events), detail="chain verifies")


def audit_nexusone_db(path: str | Path) -> AuditResult:
    """Audit a NexusOne SQLite ledger file, read-only.

    Opens the database read-only (URI mode=ro) so the audit itself
    cannot modify the ledger it checks. A missing file or missing
    events table is reported as a failed audit, not an exception.
    """
    p = Path(path)
    if not p.exists():
        return AuditResult(ok=False, events=0, detail=f"ledger file not found: {p}")
    try:
        conn = sqlite3.connect(f"file:{p}?mode=ro", uri=True)
        try:
            rows = conn.execute(
                "SELECT seq,event_id,timestamp,type,payload,prev_hash,event_hash "
                "FROM events ORDER BY seq"
            ).fetchall()
        finally:
            conn.close()
    except sqlite3.Error as exc:
        return AuditResult(ok=False, events=0, detail=f"could not read ledger: {exc}")
    events = [
        {
            "seq": r[0],
            "event_id": r[1],
            "timestamp": r[2],
            "type": r[3],
            "payload": json.loads(r[4]),
            "prev_hash": r[5],
            "event_hash": r[6],
        }
        for r in rows
    ]
    return audit_events(events)
