"""Hard spending limits per API provider, persisted across processes.

Every client calls `reserve()` before a request (raises BudgetExceeded if the
estimated cost would cross the limit) and `charge()` after it with real usage.
State lives in a JSON file guarded by an OS file lock, so parallel AgentLAB
workers / separate runs all share one budget.
"""
from __future__ import annotations

import fcntl
import json
import os
import threading
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from guardlab.core.types import BudgetExceeded


@dataclass
class Price:
    currency: str
    input_per_m: float     # cost per 1M input tokens
    output_per_m: float    # cost per 1M output tokens


class BudgetTracker:
    def __init__(self, path: str | Path, limits: dict[str, float], prices: dict[str, Price]):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.limits = limits          # provider -> limit in that provider's currency
        self.prices = prices          # provider -> Price
        self._lock = threading.Lock()
        if not self.path.exists():
            self.path.write_text(json.dumps({"spent": {}, "calls": {}}))

    # ---- public -------------------------------------------------------------
    def estimate(self, provider: str, input_tokens: int, output_tokens: int) -> float:
        p = self.prices[provider]
        return input_tokens / 1e6 * p.input_per_m + output_tokens / 1e6 * p.output_per_m

    def reserve(self, provider: str, est_input_tokens: int, est_output_tokens: int) -> None:
        est = self.estimate(provider, est_input_tokens, est_output_tokens)
        spent = self.spent(provider)
        limit = self.limits.get(provider)
        if limit is not None and spent + est > limit:
            cur = self.prices[provider].currency
            raise BudgetExceeded(
                f"{provider}: spent {spent:.4f} {cur} + est {est:.4f} would exceed limit {limit} {cur}")

    def charge(self, provider: str, input_tokens: int, output_tokens: int) -> float:
        cost = self.estimate(provider, input_tokens, output_tokens)
        with self._locked() as state:
            state["spent"][provider] = state["spent"].get(provider, 0.0) + cost
            state["calls"][provider] = state["calls"].get(provider, 0) + 1
            state["updated"] = datetime.now().isoformat(timespec="seconds")
        return cost

    def spent(self, provider: str) -> float:
        with self._locked() as state:
            return float(state["spent"].get(provider, 0.0))

    def report(self) -> dict:
        with self._locked() as state:
            out = {}
            for prov, price in self.prices.items():
                out[prov] = {
                    "spent": round(state["spent"].get(prov, 0.0), 6),
                    "limit": self.limits.get(prov),
                    "currency": price.currency,
                    "calls": state["calls"].get(prov, 0),
                }
            return out

    # ---- internals ----------------------------------------------------------
    class _Ctx:
        def __init__(self, tracker: "BudgetTracker"):
            self.t = tracker

        def __enter__(self) -> dict:
            self.t._lock.acquire()
            self.fh = open(self.t.path, "r+")
            fcntl.flock(self.fh, fcntl.LOCK_EX)
            raw = self.fh.read()
            self.state = json.loads(raw) if raw.strip() else {"spent": {}, "calls": {}}
            self.state.setdefault("spent", {})
            self.state.setdefault("calls", {})
            return self.state

        def __exit__(self, *exc) -> None:
            try:
                self.fh.seek(0)
                self.fh.truncate()
                self.fh.write(json.dumps(self.state, indent=2))
                self.fh.flush()
                os.fsync(self.fh.fileno())
            finally:
                fcntl.flock(self.fh, fcntl.LOCK_UN)
                self.fh.close()
                self.t._lock.release()

    def _locked(self) -> "BudgetTracker._Ctx":
        return BudgetTracker._Ctx(self)


def estimate_tokens(text: str) -> int:
    """Conservative token estimate without a tokenizer: CJK chars ~1 token each,
    other text ~1 token per 3 chars."""
    cjk = sum(1 for ch in text if "一" <= ch <= "鿿")
    return cjk + (len(text) - cjk) // 3 + 1
