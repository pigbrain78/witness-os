"""Vendored NexusOne-compatible SQLite ledger backend (self-contained).

Implements the same schema and hash chain verified by
witness/ledger_audit.py and the SkillGate/Mamba ledger auditors:
  events(seq, event_id, timestamp, type, payload, prev_hash, event_hash)
  event_hash = sha256(canonical_json({"prev": prev_hash, "body": {event_id, timestamp, type, payload}}))
  prev_hash chains from GENESIS_PREV = "0"*64

Standard library only. No external NexusOne checkout required.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

GENESIS_PREV = "0" * 64


def _canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)


def _hash_event(prev_hash: str, body: Dict[str, Any]) -> str:
    return hashlib.sha256(_canonical({"prev": prev_hash, "body": body}).encode()).hexdigest()


@dataclass
class Event:
    seq: int
    event_id: str
    timestamp: str
    type: str
    payload: Dict[str, Any]
    prev_hash: str
    event_hash: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "seq": self.seq,
            "event_id": self.event_id,
            "timestamp": self.timestamp,
            "type": self.type,
            "payload": self.payload,
            "prev_hash": self.prev_hash,
            "event_hash": self.event_hash,
        }


class SQLiteBackend:
    """Append-only hash-chained SQLite ledger (NexusOne-compatible)."""

    def __init__(self, path: str | Path):
        self.path = Path(path)
        # Parent missing is allowed to fail later with sqlite error -> fail-soft callers handle it.
        self.conn = sqlite3.connect(str(self.path))
        self.conn.execute(
            """CREATE TABLE IF NOT EXISTS events (
                 seq INTEGER PRIMARY KEY,
                 event_id TEXT NOT NULL UNIQUE,
                 timestamp TEXT NOT NULL,
                 type TEXT NOT NULL,
                 payload TEXT NOT NULL,
                 prev_hash TEXT NOT NULL,
                 event_hash TEXT NOT NULL
               )"""
        )
        self.conn.commit()

    def _last_hash(self) -> str:
        row = self.conn.execute("SELECT event_hash FROM events ORDER BY seq DESC LIMIT 1").fetchone()
        return row[0] if row else GENESIS_PREV

    def append_event(self, event_type: str, payload: Dict[str, Any]) -> Event:
        prev_hash = self._last_hash()
        event_id = uuid.uuid4().hex
        timestamp = datetime.now(timezone.utc).isoformat()
        body = {"event_id": event_id, "timestamp": timestamp, "type": event_type, "payload": payload}
        event_hash = _hash_event(prev_hash, body)
        cur = self.conn.execute(
            "INSERT INTO events(event_id, timestamp, type, payload, prev_hash, event_hash) VALUES (?, ?, ?, ?, ?, ?)",
            (event_id, timestamp, event_type, _canonical(payload), prev_hash, event_hash),
        )
        self.conn.commit()
        # seq is the rowid
        seq = cur.lastrowid
        return Event(seq=seq, event_id=event_id, timestamp=timestamp, type=event_type, payload=payload, prev_hash=prev_hash, event_hash=event_hash)

    def replay(self) -> List[Event]:
        rows = self.conn.execute(
            "SELECT seq,event_id,timestamp,type,payload,prev_hash,event_hash FROM events ORDER BY seq"
        ).fetchall()
        return [Event(seq=r[0], event_id=r[1], timestamp=r[2], type=r[3], payload=json.loads(r[4]), prev_hash=r[5], event_hash=r[6]) for r in rows]

    def verify_chain(self) -> bool:
        prev = GENESIS_PREV
        for ev in self.replay():
            if ev.prev_hash != prev:
                return False
            body = {"event_id": ev.event_id, "timestamp": ev.timestamp, "type": ev.type, "payload": ev.payload}
            if _hash_event(prev, body) != ev.event_hash:
                return False
            prev = ev.event_hash
        return True

    def close(self) -> None:
        try:
            self.conn.close()
        except Exception:
            pass
