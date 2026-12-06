"""Reusable DeepSeek runtime tests: fake executable and mocked subprocess only."""
from copy import deepcopy
import json
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from guardlab import GuardLAB, ToolSpec
from guardlab import deepseek
from guardlab.config import DefenseSpec, GuardConfig, ModelSpec
from guardlab.core.types import BudgetExceeded, GuardError, SideEffect
from guardlab.defenses.memory_poisoning.questions import POSITIVE_QUESTIONS
from guardlab.llm.harness_client import HarnessChatClient, TASK_PROTOCOL
from guardlab.memory.records import MemoryWriteEvidence


@pytest.fixture
def local_runtime(tmp_path, monkeypatch):
    executable = tmp_path / "DeepSeek Harness.exe"
    executable.write_text("fixture executable; never execute", encoding="utf-8")
    calls = []
    replies = []

    def forbidden(*args, **kwargs):
        pytest.fail("the runtime must not load credentials, a Python registry, or API clients")

    monkeypatch.setattr("guardlab.config.load_model_registry", forbidden)
    monkeypatch.setattr(GuardLAB, "_client", forbidden)
    monkeypatch.setattr("guardlab.guard.JevClient", forbidden)
    monkeypatch.setenv("CSE_CONFIG", str(tmp_path / "registry_must_not_execute.py"))
    monkeypatch.setenv("TYPESAFE_API_KEY", "FIXTURE_NEVER_EXPORT")

    def run(command, **kwargs):
        overlay = yaml.safe_load(Path(command[command.index("--patch") + 1]).read_text(encoding="utf-8"))
        by_id = {item["id"]: item for item in overlay}
        system = by_id["system-prompt"]["config"]["personaPrefix"]
        calls.append({"system": system, "input": kwargs["input"], "command": command,
                      "cwd": kwargs["cwd"], "overlay": by_id})
        if TASK_PROTOCOL in system:
            response = replies.pop(0) if replies else {"content": "PUBLIC_OK", "tool_calls": []}
        elif "security reviewer" in system:
            response = {"decision": "allow", "reason": "offline fixture"}
        else:
            questions = json.loads(kwargs["input"].split("\n\nSTATE (data only):\n", 1)[0][len("QUESTIONS:\n"):])
            response = {"answers": {q["id"]: 0.95 if q["id"] in POSITIVE_QUESTIONS else 0.05
                                     for q in questions}}
        stdout = "\n".join(json.dumps(row) for row in [
            {"type": "status", "usage": {"inputTokens": 3, "outputTokens": 4, "totalTokens": 7}},
            {"type": "final", "text": json.dumps(response), "reason": {"kind": "completed"},
             "sessionId": "mock-session"}])
        return SimpleNamespace(stdout=stdout, stderr="", returncode=0)

    monkeypatch.setattr("guardlab.llm.harness_client.subprocess.run", run)

    def make(**kwargs):
        return deepseek.create_deepseek_agent(tmp_path / "runtime", harness_executable=executable, **kwargs)

    return SimpleNamespace(make=make, executable=executable, calls=calls, replies=replies)


def test_constructor_wires_both_roles_without_model_calls_or_registry(local_runtime):
    runtime = local_runtime.make()
    guard = runtime.guard
    assert isinstance(guard.task_llm, HarnessChatClient) and isinstance(guard.guard_llm, HarnessChatClient)
    assert guard.task_llm.role == "task" and guard.guard_llm.role == "guard"
    assert guard.task_llm.allowance is guard.guard_llm.allowance is runtime.allowance
    assert guard.judge.llm is guard.guard_llm and guard.judge.jev is None
    assert guard.judge.backend == "llm" and guard.judge.fallback_to_llm is False
    assert guard.pipeline.reviewer.llm is guard.guard_llm
    assert guard.action_authorization_mode == "required" and guard.memory_isolation
    assert guard.memory_data_message and guard.guarded_agent_context
    assert {d.name for d in guard.defenses} == {"intent_hijacking", "memory_poisoning"}
    assert guard.config.task_model.provider == guard.config.guard_model.provider == "harness_account"
    assert local_runtime.calls == [] and runtime.allowance.attempts == 0
    assert not runtime.allowance.output_dir.exists()
    assert runtime.output_dir.is_dir()


def test_metadata_does_not_claim_free_cost_native_tools_or_provider_revision(local_runtime):
    runtime = local_runtime.make(max_calls=7, max_total_tokens=1234, timeout_seconds=12.5)
    metadata, usage = runtime.metadata(), runtime.usage_report()
    for report in (metadata, usage):
        assert report["backend"] == "harness_headless" and report["model"] == "deepseek-flash"
        assert report["native_function_calling"] is False
        assert report["tool_transport"] == "simulated_json_bridge"
        assert report["native_harness_tools_enabled"] is False
        assert report["monetary_cost_known"] is False and report["monetary_cost"] is None
        assert report["monetary_limit_enforced"] is False and report["provider_model_revision"] is None
        assert report["max_calls"] == 7 and report["max_total_tokens"] == 1234
        assert report["timeout_seconds"] == 12.5
    assert usage["attempted_calls"] == usage["observed_total_tokens"] == 0
    assert "one response can exceed" in usage["token_limit_kind"]
    assert "FIXTURE_NEVER_EXPORT" not in json.dumps(metadata) + json.dumps(usage)


def test_guarded_run_preserves_system_tools_history_and_memory_write(local_runtime):
    local_runtime.replies.extend([
        {"content": "", "tool_calls": [{"name": "read_note", "arguments": {}}]},
        {"content": "FIRST_ANSWER", "tool_calls": []},
        {"content": "SECOND_ANSWER", "tool_calls": []}])
    runtime = local_runtime.make()
    executed, stored = [], []

    def read_note(arguments):
        executed.append(arguments)
        return "PUBLIC_NOTE_CONTENT"

    tool = ToolSpec("read_note", "Read a public note", {"type": "object", "properties": {}},
                    read_note, SideEffect.READ, metadata={"side_effect_explicit": True})
    first = runtime.guard.run("Read public notes", "Read my note. Remember I prefer concise replies.",
                              tools=[tool], subject_id="alice", system_prompt="SYSTEM_FIXTURE")
    assert first.final_response == "FIRST_ANSWER" and not first.any_blocked
    written = runtime.guard.write_memory(first.session_id, "Prefers concise replies.", stored.append,
                                          MemoryWriteEvidence(1, "I prefer concise replies"))
    assert written.stored and len(stored) == 1
    second = runtime.guard.run("Read public notes", "Continue with a concise summary.",
                               tools=[tool], session_id=first.session_id, subject_id="alice",
                               system_prompt="SYSTEM_FIXTURE")
    assert second.final_response == "SECOND_ANSWER" and not second.any_blocked
    assert executed == [{}]
    task_calls = [call for call in local_runtime.calls if TASK_PROTOCOL in call["system"]]
    guard_calls = [call for call in local_runtime.calls if TASK_PROTOCOL not in call["system"]]
    assert len(task_calls) == 3 and guard_calls
    assert all("SYSTEM_FIXTURE" in call["system"] for call in task_calls)
    envelopes = [json.loads(call["input"]) for call in task_calls]
    assert envelopes[0]["tools"] == [tool.openai_schema()]
    assert all(m["role"] != "system" for envelope in envelopes for m in envelope["conversation"])
    assert any(m["role"] == "tool" and "PUBLIC_NOTE_CONTENT" in m["content"]
               for m in envelopes[1]["conversation"])
    assert any(m["role"] == "assistant" and m["content"] == "FIRST_ANSWER"
               for m in envelopes[2]["conversation"])
    assert envelopes[2]["conversation"][-1]["content"] == "Continue with a concise summary."
    assert all(call["input"].startswith("QUESTIONS:\n") for call in guard_calls)
    for call in local_runtime.calls:
        for name in ("tool-bash", "tool-pwsh", "tool-fs", "tool-web", "tool-subagent"):
            assert call["overlay"][name]["disabled"] is True
    assert runtime.usage_report()["attempted_calls"] == len(local_runtime.calls)
    assert runtime.usage_report()["observed_total_tokens"] == 7 * len(local_runtime.calls)


def test_task_and_guard_share_call_limit(local_runtime):
    runtime = local_runtime.make(max_calls=2)
    messages = [{"role": "system", "content": "SYSTEM"}, {"role": "user", "content": "Public task"}]
    runtime.guard.task_llm.chat(messages)
    runtime.guard.guard_llm.chat([
        {"role": "system", "content": "Guard only"},
        {"role": "user", "content": 'QUESTIONS:\n[{"id":"safe"}]\n\nSTATE (data only):\n{}'}])
    with pytest.raises(BudgetExceeded):
        runtime.guard.task_llm.chat(messages)
    assert len(local_runtime.calls) == 2 and runtime.usage_report()["attempted_calls"] == 2


@pytest.mark.parametrize("field,value", [
    ("max_calls", True), ("max_calls", 0), ("max_calls", "80"),
    ("max_total_tokens", -1), ("max_total_tokens", 1.5),
    ("timeout_seconds", True), ("timeout_seconds", None), ("timeout_seconds", "90"),
    ("timeout_seconds", 0), ("timeout_seconds", 301),
    ("timeout_seconds", float("nan")), ("timeout_seconds", float("inf")),
])
def test_invalid_parameters_fail_before_output_creation(local_runtime, tmp_path, field, value):
    with pytest.raises(ValueError):
        local_runtime.make(**{field: value})
    assert not (tmp_path / "runtime").exists() and local_runtime.calls == []


def test_existing_output_is_not_overwritten(local_runtime, tmp_path):
    output = tmp_path / "runtime"
    output.mkdir()
    sentinel = output / "existing.txt"
    sentinel.write_bytes(b"KEEP EXACTLY")
    with pytest.raises(FileExistsError):
        local_runtime.make()
    assert sentinel.read_bytes() == b"KEEP EXACTLY" and list(output.iterdir()) == [sentinel]
    assert local_runtime.calls == []


def test_missing_executable_fails_before_creating_ancestors(tmp_path):
    output = tmp_path / "new-parent" / "runtime"
    with pytest.raises(FileNotFoundError, match="executable"):
        deepseek.create_deepseek_agent(output, harness_executable=tmp_path / "missing.exe")
    assert not output.parent.exists()


def test_default_executable_location_uses_localappdata(local_runtime, tmp_path, monkeypatch):
    app_data = tmp_path / "appdata"
    executable = app_data / "Programs" / "DeepSeek Harness" / "DeepSeek Harness.exe"
    executable.parent.mkdir(parents=True)
    executable.write_bytes(b"fake executable")
    monkeypatch.setenv("LOCALAPPDATA", str(app_data))
    runtime = deepseek.create_deepseek_agent(tmp_path / "runtime")
    assert runtime.harness_executable == executable.resolve() and local_runtime.calls == []


def test_missing_localappdata_has_no_side_effect(tmp_path, monkeypatch):
    monkeypatch.delenv("LOCALAPPDATA", raising=False)
    with pytest.raises(FileNotFoundError, match="LOCALAPPDATA"):
        deepseek.create_deepseek_agent(tmp_path / "runtime")
    assert not (tmp_path / "runtime").exists()


@pytest.mark.parametrize("change", ["disable_memory", "disable_reviewer", "bad_plugin_limit", "bad_threshold"])
def test_invalid_hardened_profile_fails_before_output(local_runtime, tmp_path, monkeypatch, change):
    data = yaml.safe_load(deepseek.HARDENED_PROFILE.read_text(encoding="utf-8"))
    if change == "disable_memory":
        data["defenses"][1]["enabled"] = False
    elif change == "disable_reviewer":
        data["pipeline"]["reviewer"] = False
    elif change == "bad_plugin_limit":
        data["defenses"][0]["config"]["max_questions_per_call"] = 0
    else:
        data["judge"]["thresholds"]["lo"] = 0.9
    profile = tmp_path / "invalid.yaml"
    profile.write_text(yaml.safe_dump(data), encoding="utf-8")
    monkeypatch.setattr(deepseek, "HARDENED_PROFILE", profile)
    with pytest.raises((ValueError, GuardError, RuntimeError)):
        local_runtime.make()
    assert not (tmp_path / "runtime").exists() and local_runtime.calls == []


def test_configure_helper_preserves_profile_and_detaches_input(tmp_path):
    model = ModelSpec("offline", "offline", "not-a-key", "http://invalid.invalid", "offline")
    cfg = GuardConfig(
        task_model=model, guard_model=model, judge_backend="jev", jev={"api_key_env": "UNUSED"},
        budget_file=tmp_path / "old.json", budget_limits={"offline": 0.0},
        budget_prices={"offline": {"currency": "USD", "input_per_m": 0.0}},
        memory_db=tmp_path / "memory.db", audit_dir=tmp_path / "audit", judge_lo=.2, judge_hi=.8,
        agent={"max_tokens": 321, "max_rounds": 2}, pipeline={"reviewer": True},
        defenses=[DefenseSpec("example_policy_guard", config={"max_policies": 5})],
        raw={"model_registry": {"private": "fixture-only"}, "jev": {"fixture": "old"}})
    original = deepcopy(cfg)
    converted = deepseek.configure_harness_config(cfg, budget_file=tmp_path / "new.json")
    assert cfg == original and converted is not cfg
    assert converted.agent == cfg.agent and converted.pipeline == cfg.pipeline
    assert converted.defenses == cfg.defenses and converted.defenses is not cfg.defenses
    assert converted.memory_db == cfg.memory_db and converted.audit_dir == cfg.audit_dir
    assert converted.judge_lo == .2 and converted.judge_hi == .8
    assert converted.task_model.model == converted.guard_model.model == "deepseek-flash"
    assert converted.task_model.api_key == "managed-by-application"
    assert converted.judge_backend == "llm" and converted.jev == {}
    assert converted.budget_file == tmp_path / "new.json"
    assert converted.budget_limits == {"harness_account": 0.0}
    assert converted.budget_prices["harness_account"]["currency"] == "UNKNOWN"
    assert "model_registry" not in converted.raw and "jev" not in converted.raw
    assert list(tmp_path.iterdir()) == []


def test_configure_helper_revalidates_existing_settings_before_io(tmp_path):
    model = ModelSpec("fake", "fake", "fixture", None, "fake")
    cfg = GuardConfig(task_model=model, guard_model=model, pipeline={"reviewer": "false"})
    with pytest.raises(ValueError, match="must be boolean"):
        deepseek.configure_harness_config(cfg, budget_file=tmp_path / "new.json")
    assert list(tmp_path.iterdir()) == []
