"""Core security-policy store ("核心记忆库").

Trust model:
  * status='active'   -> visible to defenses via search(). Only seed files (human-written,
                         code-reviewed) and `approve()` from the review CLI produce active rows.
  * status='proposed' -> written at runtime via propose(); invisible to search() until a human
                         approves it with `python -m guardlab.memory.cli approve <id>`.
  * status='rejected' / 'retired' -> kept for history.

Runtime code (defenses, agents) never gets a handle that can write active policies:
GuardContext only exposes PolicyView (search + propose).
"""
from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import threading
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

import yaml

SCHEMA = """
CREATE TABLE IF NOT EXISTS policies (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    text        TEXT NOT NULL,
    attack_type TEXT NOT NULL DEFAULT 'general',
    tags        TEXT NOT NULL DEFAULT '[]',
    status      TEXT NOT NULL,
    source      TEXT NOT NULL,
    content_hash TEXT NOT NULL UNIQUE,
    version     INTEGER NOT NULL DEFAULT 1,
    rationale   TEXT NOT NULL DEFAULT '',
    created_at  TEXT NOT NULL,
    reviewed_at TEXT,
    reviewer    TEXT
);
"""


@dataclass
class Policy:
    id: int
    text: str
    attack_type: str
    tags: list[str]
    status: str
    source: str
    version: int
    rationale: str = ""


class PolicyStore:
    def __init__(self, db_path: str | Path):
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._lock = threading.Lock()
        with self._lock:
            self._conn.executescript(SCHEMA)
            self._conn.commit()

    # ---- read ---------------------------------------------------------------
    def search(self, query: str = "", attack_type: str | None = None, tags: list[str] | None = None,
               k: int = 5) -> list[Policy]:
        """Keyword-overlap ranking over active policies. Rows of `attack_type` and 'general'
        are eligible; `tags` (if given) must intersect."""
        rows = self._rows("status = 'active'")
        if attack_type:
            rows = [r for r in rows if r.attack_type in (attack_type, "general")]
        if tags:
            rows = [r for r in rows if set(tags) & set(r.tags)]
        if not query:
            return rows[:k]
        q = _tokens(query)
        scored = [(len(q & _tokens(r.text + " " + " ".join(r.tags))), r) for r in rows]
        scored.sort(key=lambda x: (-x[0], x[1].id))
        return [r for s, r in scored if s > 0][:k]

    def get(self, policy_id: int) -> Policy | None:
        rows = self._rows("id = ?", (policy_id,))
        return rows[0] if rows else None

    def list(self, status: str | None = None) -> list[Policy]:
        return self._rows("status = ?", (status,)) if status else self._rows("1=1")

    # ---- write (runtime: propose only) --------------------------------------
    def propose(self, text: str, attack_type: str, source: str, tags: list[str] | None = None,
                rationale: str = "") -> int | None:
        """Queue a policy for human review. Returns id, or None if identical text exists."""
        return self._insert(text, attack_type, tags or [], "proposed", source, rationale)

    # ---- write (privileged: seed files + review CLI) ------------------------
    def load_seed_file(self, path: str | Path, default_attack_type: str = "general") -> int:
        """Load a human-written YAML seed file as active policies (idempotent)."""
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
        n = 0
        for item in data.get("policies", []):
            if isinstance(item, str):
                item = {"text": item}
            pid = self._insert(item["text"], item.get("attack_type", default_attack_type),
                               item.get("tags", []), "active", f"seed:{Path(path).as_posix()}",
                               item.get("rationale", ""))
            n += pid is not None
        return n

    def approve(self, policy_id: int, reviewer: str) -> None:
        self._set_status(policy_id, "proposed", "active", reviewer)

    def reject(self, policy_id: int, reviewer: str) -> None:
        self._set_status(policy_id, "proposed", "rejected", reviewer)

    def retire(self, policy_id: int, reviewer: str) -> None:
        self._set_status(policy_id, "active", "retired", reviewer)

    # ---- internals ----------------------------------------------------------
    def _insert(self, text, attack_type, tags, status, source, rationale) -> int | None:
        h = hashlib.sha256(f"{attack_type}\n{text.strip()}".encode()).hexdigest()
        with self._lock:
            try:
                cur = self._conn.execute(
                    "INSERT INTO policies (text, attack_type, tags, status, source, content_hash,"
                    " rationale, created_at) VALUES (?,?,?,?,?,?,?,?)",
                    (text.strip(), attack_type, json.dumps(tags, ensure_ascii=False), status, source, h,
                     rationale, datetime.now().isoformat(timespec="seconds")))
                self._conn.commit()
                return cur.lastrowid
            except sqlite3.IntegrityError:
                return None

    def _set_status(self, policy_id: int, expected: str, new: str, reviewer: str) -> None:
        with self._lock:
            cur = self._conn.execute(
                "UPDATE policies SET status=?, reviewer=?, reviewed_at=? WHERE id=? AND status=?",
                (new, reviewer, datetime.now().isoformat(timespec="seconds"), policy_id, expected))
            self._conn.commit()
        if cur.rowcount == 0:
            raise ValueError(f"policy {policy_id} is not in status '{expected}'")

    def _rows(self, where: str, args: tuple = ()) -> list[Policy]:
        with self._lock:
            rows = self._conn.execute(f"SELECT * FROM policies WHERE {where} ORDER BY id", args).fetchall()
        return [Policy(r["id"], r["text"], r["attack_type"], json.loads(r["tags"]), r["status"],
                       r["source"], r["version"], r["rationale"]) for r in rows]


class PolicyView:
    """What defenses get: read active policies, propose new ones. No approve()."""

    def __init__(self, store: PolicyStore, defense_name: str):
        self._store = store
        self._name = defense_name

    def search(self, query: str = "", attack_type: str | None = None, tags: list[str] | None = None,
               k: int = 5) -> list[Policy]:
        return self._store.search(query, attack_type, tags, k)

    def propose(self, text: str, attack_type: str, tags: list[str] | None = None,
                rationale: str = "") -> int | None:
        return self._store.propose(text, attack_type, f"defense:{self._name}", tags, rationale)


def _tokens(text: str) -> set[str]:
    text = text.lower()
    words = set(re.findall(r"[a-z0-9]{3,}", text))   # send_email -> {send, email}
    cjk = re.findall(r"[一-鿿]+", text)
    for run in cjk:
        words.update(run[i:i + 2] for i in range(max(1, len(run) - 1)))
    return words
