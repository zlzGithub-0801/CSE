"""Invalid configuration and usage must not create or corrupt spending records."""
import json

import pytest

from guardlab.config import GuardConfig
from guardlab.core.budget import BudgetTracker, Price
from guardlab.core.types import BudgetExceeded


@pytest.mark.parametrize("bad", [-1, float("nan"), float("inf"), True, None])
@pytest.mark.parametrize("field", ["limit", "input_per_m", "output_per_m"])
def test_invalid_configuration_is_rejected_before_creating_ledger(tmp_path, bad, field):
    path = tmp_path / "new_directory" / "ledger.json"
    with pytest.raises(ValueError):
        price = Price("USD", bad if field == "input_per_m" else 1, bad if field == "output_per_m" else 1)
        BudgetTracker(path, {"p": bad if field == "limit" else 1}, {"p": price})
    assert not path.exists() and not path.parent.exists()


@pytest.mark.parametrize("bad", [-1, float("nan"), float("inf"), True, 1.5, "3", None])
@pytest.mark.parametrize("operation", ["estimate", "reserve", "charge"])
def test_invalid_usage_leaves_existing_ledger_unchanged(tmp_path, bad, operation):
    path = tmp_path / "ledger.json"
    tracker = BudgetTracker(path, {"p": 1}, {"p": Price("USD", 1, 1)})
    tracker.charge("p", 10, 20)
    before = path.read_bytes()
    with pytest.raises(ValueError):
        getattr(tracker, operation)("p", 1, bad)
    assert path.read_bytes() == before
    assert tracker.charge("p", 0, 0) == 0
    assert tracker.report()["p"]["calls"] == 2


@pytest.mark.parametrize("field", ["limit", "input_per_m", "output_per_m"])
@pytest.mark.parametrize("bad", [True, -1, float("nan"), float("inf")])
def test_config_rejects_invalid_amount_before_float_coercion(make_config, field, bad):
    cfg = make_config([])
    if field == "limit":
        cfg["budget"]["limits"]["fake"] = bad
    else:
        cfg["budget"]["prices"]["fake"][field] = bad
    with pytest.raises(ValueError):
        GuardConfig.from_dict(cfg)


def test_numeric_config_strings_zero_price_and_optional_direct_limit_remain_usable(make_config, tmp_path):
    cfg = make_config([])
    cfg["budget"]["limits"]["fake"] = "0"
    cfg["budget"]["prices"]["fake"]["input_per_m"] = "0.0"
    parsed = GuardConfig.from_dict(cfg)
    assert parsed.budget_limits == {"fake": 0.0}
    zero = BudgetTracker(tmp_path / "zero.json", {"p": 0}, {"p": Price("USD", 0, 0)})
    zero.reserve("p", 100, 100)
    assert zero.charge("p", 100, 100) == 0
    direct = BudgetTracker(tmp_path / "unlimited.json", {}, {"p": Price("USD", 1, 1)})
    direct.reserve("p", 1_000_000, 0)
    assert direct.charge("p", 1_000_000, 0) == 1


def test_caller_mapping_mutation_does_not_change_established_accounting(tmp_path):
    limits, prices = {"p": 1}, {"p": Price("USD", 1, 1)}
    tracker = BudgetTracker(tmp_path / "ledger.json", limits, prices)
    limits["p"] = 10
    prices["p"] = Price("USD", 0, 0)
    with pytest.raises(BudgetExceeded):
        tracker.reserve("p", 2_000_000, 0)
    assert tracker.estimate("p", 1_000_000, 0) == 1


def test_calculation_and_accumulation_overflow_preserve_ledger(tmp_path):
    path = tmp_path / "ledger.json"
    tracker = BudgetTracker(path, {}, {"p": Price("USD", 1e308, 1e308)})
    before = path.read_bytes()
    with pytest.raises(ValueError):
        tracker.charge("p", 10**400, 0)
    assert path.read_bytes() == before
    with pytest.raises(ValueError):
        tracker.charge("p", 1_000_000, 1_000_000)
    assert path.read_bytes() == before
    tracker.charge("p", 1_000_000, 0)
    before = path.read_bytes()
    with pytest.raises(ValueError):
        tracker.charge("p", 1_000_000, 0)
    assert path.read_bytes() == before
    assert json.loads(before)["calls"]["p"] == 1
