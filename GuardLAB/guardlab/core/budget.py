"""Hard spending limits per API provider, persisted across processes.

Every client calls `reserve()` before a request (raises BudgetExceeded if the
estimated cost would cross the limit) and `charge()` after it with real usage.
State lives in a JSON file guarded by an OS file lock, so parallel AgentLAB
workers / separate runs all share one budget.
"""
from __future__ import annotations

import json
import math
import os
import threading
import tempfile
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from guardlab.core.types import BudgetExceeded

if os.name == "nt":
    import msvcrt
else:
    import fcntl


def budget_amount(value, label: str, *, allow_string: bool = False) -> float:
    """Normalize finite nonnegative money; only configuration may parse strings."""
    if isinstance(value, bool) or not isinstance(value, (int, float, str) if allow_string else (int, float)):
        raise ValueError(f"{label} must be a finite nonnegative number")
    try:
        number = float(value)
    except (ValueError, OverflowError) as exc:
        raise ValueError(f"{label} must be a finite nonnegative number") from exc
    if not math.isfinite(number) or number < 0:
        raise ValueError(f"{label} must be a finite nonnegative number")
    return number


@dataclass(frozen=True)
class Price:
    currency: str
    input_per_m: float     # cost per 1M input tokens
    output_per_m: float    # cost per 1M output tokens

    def __post_init__(self):
        object.__setattr__(self, "input_per_m", budget_amount(self.input_per_m, "input price"))
        object.__setattr__(self, "output_per_m", budget_amount(self.output_per_m, "output price"))


class BudgetTracker:
    def __init__(self, path: str | Path, limits: dict[str, float], prices: dict[str, Price]):
        checked_limits = {provider: budget_amount(limit, "budget limit") for provider, limit in limits.items()}
        if any(not isinstance(price, Price) for price in prices.values()):
            raise ValueError("budget prices must be Price objects")
        if any(provider not in prices for provider in checked_limits):
            raise ValueError("each limited provider must have a price")
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.limits = checked_limits  # provider -> limit in that provider's currency
        self.prices = dict(prices)    # immutable Price values, independent of caller mappings
        self._lock = threading.Lock()
        # A stable sidecar lock also protects initialization and JSON rewrites.
        # reserve() remains an admission check, not an in-flight reservation;
        # run paid experiments sequentially until reservation accounting is added.
        with self._locked():
            pass

    # ---- public -------------------------------------------------------------
    def estimate(self, provider: str, input_tokens: int, output_tokens: int) -> float:
        if any(type(tokens) is not int or tokens < 0 for tokens in (input_tokens, output_tokens)):
            raise ValueError("token counts must be nonnegative integers")
        p = self.prices[provider]
        try:
            cost = input_tokens / 1e6 * p.input_per_m + output_tokens / 1e6 * p.output_per_m
        except OverflowError as exc:
            raise ValueError("token cost exceeds the numeric range") from exc
        return budget_amount(cost, "token cost")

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
            total = budget_amount(state["spent"].get(provider, 0.0) + cost, "accumulated spending")
            state["spent"][provider] = total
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
            self.lock_file = None
            self.locked = False
            try:
                self.lock_file = open(str(self.t.path) + ".lock", "a+b")
                if os.name == "nt":
                    self.lock_file.seek(0, os.SEEK_END)
                    if self.lock_file.tell() == 0:
                        self.lock_file.write(b"\0")
                        self.lock_file.flush()
                    deadline = time.monotonic() + 30
                    while True:
                        self.lock_file.seek(0)
                        try:
                            msvcrt.locking(self.lock_file.fileno(), msvcrt.LK_NBLCK, 1)
                            break
                        except OSError:
                            if time.monotonic() >= deadline:
                                raise TimeoutError("could not acquire budget file lock")
                            time.sleep(0.05)
                else:
                    fcntl.flock(self.lock_file, fcntl.LOCK_EX)
                self.locked = True
                if self.t.path.exists():
                    raw = self.t.path.read_text(encoding="utf-8")
                    if not raw.strip():
                        raise ValueError("existing budget ledger is empty; refusing to reset spending")
                    self.state = json.loads(raw)
                else:
                    self.state = {"spent": {}, "calls": {}}
                if (not isinstance(self.state, dict) or not isinstance(self.state.get("spent"), dict)
                        or not isinstance(self.state.get("calls"), dict)):
                    raise ValueError("invalid budget ledger")
                for value in self.state["spent"].values():
                    budget_amount(value, "spending value in budget ledger")
                for value in self.state["calls"].values():
                    if type(value) is not int or value < 0:
                        raise ValueError("invalid call count in budget ledger")
                return self.state
            except BaseException:
                self._release()
                raise

        def __exit__(self, *exc) -> None:
            try:
                if exc[0] is None:
                    temporary = None
                    try:
                        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", delete=False,
                                                         dir=self.t.path.parent, prefix=self.t.path.name + ".",
                                                         suffix=".tmp") as ledger:
                            temporary = Path(ledger.name)
                            ledger.write(json.dumps(self.state, indent=2, allow_nan=False))
                            ledger.flush()
                            os.fsync(ledger.fileno())
                        os.replace(temporary, self.t.path)
                    finally:
                        if temporary is not None:
                            temporary.unlink(missing_ok=True)
            finally:
                self._release()

        def _release(self) -> None:
            try:
                if self.lock_file is not None:
                    try:
                        if self.locked:
                            if os.name == "nt":
                                self.lock_file.seek(0)
                                msvcrt.locking(self.lock_file.fileno(), msvcrt.LK_UNLCK, 1)
                            else:
                                fcntl.flock(self.lock_file, fcntl.LOCK_UN)
                    finally:
                        self.lock_file.close()
            finally:
                self.t._lock.release()

    def _locked(self) -> "BudgetTracker._Ctx":
        return BudgetTracker._Ctx(self)


def estimate_tokens(text: str) -> int:
    """Conservative token estimate without a tokenizer: CJK chars ~1 token each,
    other text ~1 token per 3 chars."""
    cjk = sum(1 for ch in text if "一" <= ch <= "鿿")
    return cjk + (len(text) - cjk) // 3 + 1
