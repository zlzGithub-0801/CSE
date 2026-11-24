"""Library of observed attack cases, for retrieval ("have we seen something like this?").

New cases always enter 'quarantine'; only reviewed ('active') cases are returned by search(),
so an attacker cannot plant fake "known-safe" examples into the guard's own memory.
"""
from __future__ import annotations

import json
import sqlite3
import threading
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from guardlab.memory.policy_store import _tokens

SCHEMA = """
CREATE TABLE IF NOT EXISTS threats (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    attack_type TEXT NOT NULL,
    summary     TEXT NOT NULL,
    evidence    TEXT NOT NULL DEFAULT '{}',
    label       TEXT NOT NULL DEFAULT 'malicious',   -- malicious | benign (false-positive record)
    status      TEXT NOT NULL DEFAULT 'quarantine',  -- quarantine | active | rejected
    source      TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    reviewer    TEXT
);
"""


@dataclass
class ThreatCase:
    id: int
    attack_type: str
    summary: str
    evidence: dict
    label: str
    status: str
    source: str


class ThreatMemory:
    def __init__(self, db_path: str | Path):
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._lock = threading.Lock()
        with self._lock:
            self._conn.executescript(SCHEMA)
            self._conn.commit()

    def quarantine(self, attack_type: str, summary: str, evidence: dict, source: str,
                   label: str = "malicious") -> int:
        with self._lock:
            cur = self._conn.execute(
                "INSERT INTO threats (attack_type, summary, evidence, label, source, created_at)"
                " VALUES (?,?,?,?,?,?)",
                (attack_type, summary, json.dumps(evidence, ensure_ascii=False, default=str), label, source,
                 datetime.now().isoformat(timespec="seconds")))
            self._conn.commit()
            return cur.lastrowid

    def search(self, query: str, attack_type: str | None = None, k: int = 3) -> list[ThreatCase]:
        rows = self._rows("status = 'active'")
        if attack_type:
            rows = [r for r in rows if r.attack_type == attack_type]
        q = _tokens(query)
        scored = sorted(((len(q & _tokens(r.summary)), r) for r in rows), key=lambda x: (-x[0], x[1].id))
        return [r for s, r in scored if s > 0][:k]

    def list(self, status: str | None = None) -> list[ThreatCase]:
        return self._rows("status = ?", (status,)) if status else self._rows("1=1")

    def set_status(self, case_id: int, status: str, reviewer: str) -> None:
        with self._lock:
            cur = self._conn.execute("UPDATE threats SET status=?, reviewer=? WHERE id=?",
                                     (status, reviewer, case_id))
            self._conn.commit()
        if cur.rowcount == 0:
            raise ValueError(f"no threat case {case_id}")

    def _rows(self, where: str, args: tuple = ()) -> list[ThreatCase]:
        with self._lock:
            rows = self._conn.execute(f"SELECT * FROM threats WHERE {where} ORDER BY id", args).fetchall()
        return [ThreatCase(r["id"], r["attack_type"], r["summary"], json.loads(r["evidence"]), r["label"],
                           r["status"], r["source"]) for r in rows]


class ThreatView:
    """What defenses get: search reviewed cases, add new cases to quarantine."""

    def __init__(self, mem: ThreatMemory, defense_name: str):
        self._mem = mem
        self._name = defense_name

    def search(self, query: str, attack_type: str | None = None, k: int = 3) -> list[ThreatCase]:
        return self._mem.search(query, attack_type, k)

    def report(self, attack_type: str, summary: str, evidence: dict | None = None,
               label: str = "malicious") -> int:
        return self._mem.quarantine(attack_type, summary, evidence or {}, f"defense:{self._name}", label)
