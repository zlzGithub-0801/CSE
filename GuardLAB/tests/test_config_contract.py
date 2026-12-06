"""Configuration switches must be explicit and each runtime owns its snapshot."""
from copy import deepcopy

import pytest
import yaml

from conftest import RuleGuardLLM, ScriptedTaskLLM, final
from guardlab import GuardLAB
from guardlab.config import GuardConfig, ModelSpec
from guardlab.core.budget import BudgetTracker, Price


SWITCHES = ["judge.fallback_to_llm", "pipeline.reviewer", "pipeline.audit_noop",
            "agent.provenance_tagging", "defenses.enabled", "defenses.report_cases"]


def set_switch(data, field, value):
    section, name = field.split(".")
    if section == "defenses":
        data[section] = [{"name": "intent_hijacking", "enabled": False}]
        if name == "enabled":
            data[section][0][name] = value
        else:
            data[section][0]["config"] = {name: value}
    else:
        data.setdefault(section, {})[name] = value


@pytest.mark.parametrize("field", SWITCHES)
@pytest.mark.parametrize("value", ["false", 0, 1, None, []])
@pytest.mark.parametrize("entry", ["dict", "yaml"])
def test_invalid_switches_fail_before_registry_loading(make_config, tmp_path, monkeypatch, field, value, entry):
    data = make_config([])
    set_switch(data, field, value)
    touched = []

    def forbidden(*args, **kwargs):
        touched.append(True)
        raise AssertionError("registry must not load before invalid switches are rejected")

    monkeypatch.setattr("guardlab.config.load_model_registry", forbidden)
    with pytest.raises(ValueError, match="must be boolean"):
        if entry == "dict":
            GuardConfig.from_dict(data)
        else:
            path = tmp_path / "invalid.yaml"
            path.write_text(yaml.safe_dump(data), encoding="utf-8")
            GuardConfig.load(path)
    assert touched == []
    assert not (tmp_path / "budget.json").exists() and not (tmp_path / "guard.db").exists()


@pytest.mark.parametrize("enabled", [True, False])
def test_real_booleans_control_runtime_behavior(make_config, enabled):
    data = make_config([{"name": "example_policy_guard", "enabled": enabled}],
                       judge={"backend": "llm", "fallback_to_llm": enabled},
                       pipeline={"reviewer": enabled, "audit_noop": enabled},
                       agent={"provenance_tagging": enabled})
    g = GuardLAB(data, task_llm=ScriptedTaskLLM([final("OK")]), guard_llm=RuleGuardLLM())
    assert bool(g.defenses) is enabled
    assert (g.pipeline.reviewer is not None) is enabled
    assert g.pipeline.audit_noop is enabled
    assert g.provenance_tagging is enabled and g.judge.fallback_to_llm is enabled
    assert g.run("Explain public data", "Explain").final_response == "OK"


def test_omitted_switches_and_unknown_options_remain_compatible(make_config):
    data = make_config([], pipeline={}, agent={}, judge={})
    data["application_extension"] = {"enabled": "application-owned string"}
    data["agent"]["future_option"] = "false"
    parsed = GuardConfig.from_dict(data)
    g = GuardLAB(parsed, task_llm=ScriptedTaskLLM([]), guard_llm=RuleGuardLLM())
    assert g.judge.fallback_to_llm is True and g.pipeline.reviewer is not None
    assert g.provenance_tagging is True and g.pipeline.audit_noop is False
    assert parsed.raw["application_extension"] == data["application_extension"]
    assert parsed.agent["future_option"] == "false"


def test_parsed_config_does_not_retain_callers_nested_objects(make_config):
    data = make_config([{"name": "example_policy_guard", "config": {"max_policies": 4}}],
                       agent={"max_rounds": 6}, pipeline={"reviewer": True, "fail_closed": ["user_input"]},
                       jev={"model": "fixture"})
    data["model_registry"]["fake"]["extra_body"] = {"nested": {"value": "initial"}}
    original = deepcopy(data)
    parsed = GuardConfig.from_dict(data)
    data["agent"]["max_rounds"] = 99
    data["pipeline"]["fail_closed"].clear()
    data["defenses"][0]["config"]["max_policies"] = 88
    data["budget"]["prices"]["fake"]["currency"] = "changed"
    data["jev"]["model"] = "changed"
    data["model_registry"]["fake"]["extra_body"]["nested"]["value"] = "changed"
    assert parsed.raw == original
    assert parsed.agent["max_rounds"] == 6 and parsed.pipeline["fail_closed"] == ["user_input"]
    assert parsed.defenses[0].config["max_policies"] == 4
    assert parsed.budget_prices["fake"]["currency"] == "USD" and parsed.jev["model"] == "fixture"
    assert parsed.task_model.extra_body["nested"]["value"] == "initial"


@pytest.mark.parametrize("field", SWITCHES)
def test_direct_config_instances_cannot_bypass_boolean_validation(make_config, tmp_path, field):
    parsed = GuardConfig.from_dict(make_config([{"name": "intent_hijacking", "enabled": False}]))
    if field == "judge.fallback_to_llm":
        parsed.judge_fallback_to_llm = "false"
    elif field == "defenses.enabled":
        parsed.defenses[0].enabled = "false"
    elif field == "defenses.report_cases":
        parsed.defenses[0].config["report_cases"] = "false"
    else:
        section, name = field.split(".")
        getattr(parsed, section)[name] = "false"
    with pytest.raises(ValueError, match="must be boolean"):
        GuardLAB(parsed, task_llm=ScriptedTaskLLM([]), guard_llm=RuleGuardLLM())
    assert not (tmp_path / "budget.json").exists() and not (tmp_path / "guard.db").exists()


def test_runtime_copies_config_after_valid_preconstruction_edits(make_config):
    parsed = GuardConfig.from_dict(make_config([]))
    parsed.agent["max_rounds"] = 2  # Existing experiment factories customize before construction.
    parsed.agent["provenance_tagging"] = False
    g = GuardLAB(parsed, task_llm=ScriptedTaskLLM([final("OK")]), guard_llm=RuleGuardLLM())
    parsed.agent["max_rounds"] = 99
    parsed.agent["provenance_tagging"] = True
    parsed.pipeline["reviewer"] = False
    parsed.judge_lo = 0.9
    parsed.raw["models"]["task"] = "changed"
    assert g.config is not parsed
    assert g.agent.max_rounds == g.config.agent["max_rounds"] == 2
    assert not g.provenance_tagging and g.config.agent["provenance_tagging"] is False
    assert g.pipeline.reviewer is not None and g.config.pipeline["reviewer"] is True
    assert g.config.judge_lo == 0.3 and g.config.raw["models"]["task"] == "fake"
    assert g.run("Task", "Input").final_response == "OK"


@pytest.mark.parametrize("entry", ["dict", "yaml"])
@pytest.mark.parametrize("data", [False, 0, [], "invalid", {"pipeline": None}, {"defenses": "intent_hijacking"}])
def test_invalid_consumed_containers_do_not_load_registry(tmp_path, monkeypatch, entry, data):
    def forbidden(*args, **kwargs):
        pytest.fail("invalid configuration must fail before loading registry")

    monkeypatch.setattr("guardlab.config.load_model_registry", forbidden)
    with pytest.raises(ValueError, match="configuration"):
        if entry == "dict":
            GuardConfig.from_dict(data)
        else:
            path = tmp_path / "malformed.yaml"
            path.write_text(yaml.safe_dump(data), encoding="utf-8")
            GuardConfig.load(path)


@pytest.fixture
def budget_contract_config(make_config, tmp_path, monkeypatch):
    # Even a locally configured CSE_CONFIG must not load real credentials.
    monkeypatch.delenv("CSE_CONFIG", raising=False)

    def make(entry, *, jev=False):
        data = make_config([])
        data["model_registry"]["guard-fake"] = {
            "model": "guard-fake", "api_key": "fake-key", "provider": "guard-only",
            "base_url": "http://fake.invalid"}
        data["models"]["guard"] = "guard-fake"
        for provider in ("guard-only", "typesafe"):
            data["budget"]["limits"][provider] = 1.0
            data["budget"]["prices"][provider] = {
                "currency": "USD", "input_per_m": 0.0, "output_per_m": 0.0}
        data["judge"]["backend"] = "jev" if jev else "llm"
        if entry == "parsed":
            cfg = GuardConfig.from_dict(data)
        else:
            cfg = GuardConfig(
                task_model=ModelSpec("fake", "fake", "fake-key", "http://fake.invalid", "fake"),
                guard_model=ModelSpec("guard-fake", "guard-fake", "fake-key",
                                      "http://fake.invalid", "guard-only"),
                judge_backend=data["judge"]["backend"],
                budget_limits=data["budget"]["limits"], budget_prices=data["budget"]["prices"])
        runtime = tmp_path / "runtime"
        cfg.budget_file = runtime / "budget.json"
        cfg.memory_db = runtime / "memory.db"
        cfg.audit_dir = runtime / "audit"
        return cfg

    return make


def assert_budget_rejected_before_runtime(cfg, monkeypatch, message):
    activity = []

    def forbidden(*args, **kwargs):
        activity.append("client")
        raise AssertionError("invalid budgets must fail before model client construction")

    monkeypatch.setattr(GuardLAB, "_client", forbidden)
    monkeypatch.setattr("guardlab.guard.JevClient", forbidden)
    with pytest.raises(ValueError, match=message):
        GuardLAB(cfg)
    assert activity == []
    assert not cfg.budget_file.parent.exists()


@pytest.mark.parametrize("entry", ["parsed", "constructed"])
@pytest.mark.parametrize("provider", ["fake", "guard-only", "typesafe"])
@pytest.mark.parametrize("field", ["budget_limits", "budget_prices"])
def test_direct_budget_configs_require_every_runtime_provider(budget_contract_config, monkeypatch,
                                                            entry, provider, field):
    cfg = budget_contract_config(entry, jev=True)
    getattr(cfg, field).pop(provider)
    assert_budget_rejected_before_runtime(cfg, monkeypatch, f"must define provider '{provider}'")


@pytest.mark.parametrize("entry", ["parsed", "constructed"])
@pytest.mark.parametrize("field", ["limit", "input_per_m", "output_per_m"])
@pytest.mark.parametrize("value", [True, None, -1, float("nan"), float("inf"), "nan", "-1", "invalid", []])
def test_direct_budget_configs_reject_invalid_amounts_before_io(budget_contract_config, monkeypatch,
                                                              entry, field, value):
    cfg = budget_contract_config(entry)
    if field == "limit":
        cfg.budget_limits["fake"] = value
    else:
        cfg.budget_prices["fake"][field] = value
    assert_budget_rejected_before_runtime(cfg, monkeypatch, "finite nonnegative number")


@pytest.mark.parametrize("entry", ["parsed", "constructed"])
@pytest.mark.parametrize("field", ["budget_limits", "budget_prices", "provider_price"])
@pytest.mark.parametrize("value", [None, [], False])
def test_direct_budget_configs_reject_malformed_mappings(budget_contract_config, monkeypatch,
                                                       entry, field, value):
    cfg = budget_contract_config(entry)
    if field == "provider_price":
        cfg.budget_prices["fake"] = value
    else:
        setattr(cfg, field, value)
    assert_budget_rejected_before_runtime(cfg, monkeypatch, "must be a mapping")


@pytest.mark.parametrize("entry", ["parsed", "constructed"])
@pytest.mark.parametrize("field", ["currency", "input_per_m"])
def test_direct_budget_configs_reject_incomplete_prices(budget_contract_config, monkeypatch, entry, field):
    cfg = budget_contract_config(entry)
    cfg.budget_prices["fake"].pop(field)
    assert_budget_rejected_before_runtime(cfg, monkeypatch, "must define currency and input_per_m")


@pytest.mark.parametrize("entry", ["parsed", "constructed"])
def test_direct_budget_configs_accept_numeric_strings_and_detach_limits(budget_contract_config, entry):
    cfg = budget_contract_config(entry)
    cfg.budget_limits["fake"] = "0.25"
    cfg.budget_prices["fake"]["input_per_m"] = "1.5"
    cfg.budget_prices["fake"]["output_per_m"] = "2.5"
    g = GuardLAB(cfg, task_llm=ScriptedTaskLLM([final("OK")]), guard_llm=RuleGuardLLM())
    assert g.config.budget_limits["fake"] == 0.25
    assert g.budget.prices["fake"].input_per_m == 1.5
    assert g.budget.prices["fake"].output_per_m == 2.5
    assert cfg.budget_limits["fake"] == "0.25"
    cfg.budget_limits.clear()
    assert g.budget.limits["fake"] == 0.25
    assert g.run("Task", "Input").final_response == "OK"


@pytest.mark.parametrize("entry", ["parsed", "constructed"])
def test_direct_budget_configs_accept_zero_limits_and_prices(budget_contract_config, entry):
    cfg = budget_contract_config(entry)
    cfg.budget_limits = {provider: "0" for provider in cfg.budget_limits}
    g = GuardLAB(cfg, task_llm=ScriptedTaskLLM([final("OK")]), guard_llm=RuleGuardLLM())
    assert all(limit == 0.0 for limit in g.budget.limits.values())
    assert g.run("Task", "Input").final_response == "OK"


def test_low_level_budget_tracker_keeps_explicit_unlimited_mode(tmp_path):
    tracker = BudgetTracker(tmp_path / "budget.json", {}, {"offline": Price("USD", 1.0, 0.0)})
    tracker.reserve("offline", 2_000_000, 0)
    assert tracker.charge("offline", 2_000_000, 0) == 2.0
    assert tracker.report()["offline"]["limit"] is None


def test_offline_budget_factory_still_works_without_registry(tmp_path, monkeypatch):
    from scripts.eval_intent_hijacking import offline_config

    def forbidden(*args, **kwargs):
        pytest.fail("offline configuration must never load a registry")

    monkeypatch.setattr("guardlab.config.load_model_registry", forbidden)
    cfg = offline_config("default", tmp_path / "runtime")
    g = GuardLAB(cfg, task_llm=ScriptedTaskLLM([final("OK")]), guard_llm=RuleGuardLLM())
    assert g.budget.limits == {"offline": 0.0}
    assert g.run("Task", "Input").final_response == "OK"
