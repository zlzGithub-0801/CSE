"""Append-only JSONL log of every guard decision (for replay, debugging and evaluation)."""
from __future__ import annotations

import json
import threading
from dataclasses import asdict, is_dataclass
from datetime import datetime
from pathlib import Path


class AuditLog:
    def __init__(self, path: str | Path, max_field_chars: int = 4000):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.max_field_chars = max_field_chars
        self._lock = threading.Lock()

    def write(self, record: dict) -> None:
        record = {"ts": datetime.now().isoformat(timespec="milliseconds"), **record}
        line = json.dumps(self._clip(record), ensure_ascii=False, default=_default)
        with self._lock, open(self.path, "a", encoding="utf-8") as f:
            f.write(line + "\n")

    def _clip(self, v):
        if isinstance(v, str) and len(v) > self.max_field_chars:
            return v[: self.max_field_chars] + f"...[+{len(v) - self.max_field_chars} chars]"
        if isinstance(v, dict):
            return {k: self._clip(x) for k, x in v.items()}
        if isinstance(v, (list, tuple)):
            return [self._clip(x) for x in v]
        return v


def _default(o):
    if is_dataclass(o):
        return asdict(o)
    if hasattr(o, "value"):
        return o.value
    return str(o)
