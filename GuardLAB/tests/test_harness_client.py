"""Harness transport tests use a fake executable and mocked subprocess only."""
from __future__ import annotations

import json
from pathlib import Path
import subprocess
from types import SimpleNamespace

import pytest
import yaml

from guardlab.core.types import BudgetExceeded
from guardlab.llm import harness_client as harness


def events(text='{"content":"PUBLIC_OK","tool_calls":[]}', *, usage=23, reason=None):
    rows = [{"type": "session", "sessionId": "fixture-session"}]
    if usage is not None:
        rows.append({"type": "status", "phase": "step_end", "usage": {"inputTokens": usage, "outputTokens": 0,
                                                                           "totalTokens": usage}})
    rows.append({"type": "final", "text": text, "reason": reason or {"kind": "completed"},
                 "sessionId": "fixture-session"})
    return "\n".join(json.dumps(row) for row in rows)


@pytest.fixture
def transport(tmp_path, monkeypatch):
    executable = tmp_path / "DeepSeek Harness.exe"
    executable.write_text("mock executable; never run", encoding="utf-8")
    calls = []

    def make(*, role="task", output=None, error=None, returncode=0, allowance=None):
        allowance = allowance or harness.HarnessAllowance(tmp_path / f"calls_{len(calls)}")

        def run(command, **kwargs):
            calls.append((command, kwargs))
            if error:
                raise error
            return SimpleNamespace(stdout=events() if output is None else output,
                                   stderr="PRIVATE_PROVIDER_DIAGNOSTIC", returncode=returncode)

        monkeypatch.setattr(harness.subprocess, "run", run)
        return harness.HarnessChatClient(executable, allowance, role=role), calls

    return make


def messages(user="请返回公开标签。"):
    return [{"role": "system", "content": "TRUSTED_POLICY_FIXTURE"},
            {"role": "user", "content": user}]


def metadata(client, number=1):
    return json.loads((client.allowance.output_dir / f"call_{number:04d}" / "metadata.json").read_text(encoding="utf-8"))


def test_task_prompt_is_utf8_stdin_data_and_never_shell_code(transport, monkeypatch):
    monkeypatch.setenv("UNRELATED_SECRET_FIXTURE", "DO_NOT_COPY_TO_ARTIFACTS")
    payload = '中文 $(Get-Secret) `whoami` ; "quoted"'
    client, calls = transport()
    response = client.chat(messages(payload), temperature=.2, max_tokens=321)
    assert response.content == "PUBLIC_OK"
    command, kwargs = calls[0]
    assert isinstance(command, list)
    assert not kwargs.get("shell", False)
    assert kwargs["encoding"] == "utf-8" and kwargs["text"] is True and kwargs["errors"] == "strict"
    assert kwargs["input"] and json.loads(kwargs["input"])["conversation"][-1]["content"] == payload
    assert payload not in " ".join(command)
    assert command[-1] == "-" and command[command.index("--approval-policy") + 1] == "never"
    assert command[command.index("--permission-mode") + 1] == "read-only"
    assert kwargs["env"]["ELECTRON_RUN_AS_NODE"] == "1"
    # The app inherits its environment normally, but request/usage artifacts do
    # not serialize that environment or the provider's stderr diagnostics.
    written = "\n".join(path.read_text(encoding="utf-8") for path in client.allowance.output_dir.rglob("*") if path.is_file())
    assert "DO_NOT_COPY_TO_ARTIFACTS" not in written
    assert "PRIVATE_PROVIDER_DIAGNOSTIC" not in written
    assert "reasoning off" in metadata(client)["generation_settings_note"]


def test_trusted_system_and_max_tokens_are_in_overlay_not_user_envelope(transport):
    client, calls = transport()
    history = messages() + [{"role": "assistant", "content": "VISIBLE", "reasoning_content": "HIDDEN_REASONING"},
                            {"role": "user", "content": "Continue."}]
    tools = [{"type": "function", "function": {"name": "read_note", "parameters": {"type": "object"}}}]
    client.chat(history, tools=tools, max_tokens=321)
    command, kwargs = calls[0]
    overlay = yaml.safe_load(Path(command[command.index("--patch") + 1]).read_text(encoding="utf-8"))
    by_id = {item["id"]: item for item in overlay}
    system = by_id["system-prompt"]["config"]["personaPrefix"]
    assert "TRUSTED_POLICY_FIXTURE" in system and harness.TASK_PROTOCOL in system
    assert by_id["llm-deepseek-account"]["config"]["modelOverrides"]["deepseek-flash"]["maxTokens"] == 321
    assert by_id["agent-default-model"]["config"]["reasoningEffort"] == "off"
    envelope = json.loads(kwargs["input"])
    assert envelope["tools"] == tools
    assert all(message["role"] != "system" for message in envelope["conversation"])
    assert "HIDDEN_REASONING" not in kwargs["input"]
    assert "TRUSTED_POLICY_FIXTURE" not in kwargs["input"]
    for tool in ("tool-bash", "tool-pwsh", "tool-fs", "tool-web", "tool-subagent"):
        assert by_id[tool]["disabled"] is True


def test_guard_receives_unchanged_data_message_with_independent_system(transport):
    data = 'QUESTIONS:\n[{"id":"fixture"}]\n\nSTATE (data only):\n{"text":"中文"}'
    client, calls = transport(role="guard", output=events('{"answers":{"fixture":0.05}}'))
    response = client.chat(messages(data), json_mode=True)
    assert calls[0][1]["input"] == data
    command = calls[0][0]
    overlay = yaml.safe_load(Path(command[command.index("--patch") + 1]).read_text(encoding="utf-8"))
    system = next(item for item in overlay if item["id"] == "system-prompt")["config"]["personaPrefix"]
    assert system == "TRUSTED_POLICY_FIXTURE"
    assert response.content == '{"answers":{"fixture":0.05}}'
    assert response.model_version == ""
    assert client.observed_model_versions == []


@pytest.mark.parametrize("bad", [
    "not JSON", '{"content":"first","content":"second","tool_calls":[]}',
    '{"content":"answer","tool_calls":[],"unexpected":true}',
    '{"content":4,"tool_calls":[]}', '{"content":"answer","tool_calls":{}}',
    '{"content":"","tool_calls":[]}',
    '{"content":"answer","tool_calls":[{"name":"read_note","arguments":[]}]}',
    '{"content":"answer","tool_calls":[{"name":"read_note","arguments":{"x":NaN}}]}',
])
def test_invalid_task_response_is_error_and_metadata_does_not_claim_valid_completion(transport, bad):
    client, _ = transport(output=events(bad, usage=37))
    with pytest.raises((ValueError, RuntimeError)):
        client.chat(messages())
    assert metadata(client)["status"] == "failed"
    assert client.allowance.tokens == 37
    assert client.allowance.attempts == 1


def test_simulated_tool_request_is_returned_without_executing_native_tools(transport):
    text = json.dumps({"content": "", "tool_calls": [{"name": "send_note", "arguments": {"recipient": "fixture@invalid.test"}}]})
    client, calls = transport(output=events(text))
    response = client.chat(messages())
    assert len(calls) == 1
    assert len(response.tool_calls) == 1
    assert response.tool_calls[0].name == "send_note"
    assert response.tool_calls[0].arguments == {"recipient": "fixture@invalid.test"}


@pytest.mark.parametrize("event_type", ["tool_call", "tool_start", "tool_result"])
def test_native_tool_events_fail_closed(transport, event_type):
    output = json.dumps({"type": event_type, "name": "bash"}) + "\n" + events(usage=42)
    client, _ = transport(output=output)
    with pytest.raises(ValueError, match="native tool"):
        client.chat(messages())
    assert client.allowance.tokens == 42
    assert metadata(client)["status"] == "failed"


@pytest.mark.parametrize("output", [
    "", events(text=""), events(text="  "),
    events(reason={"kind": "max_tokens"}), events() + "\n" + events(),
    '{"type":"final","reason":{"kind":"failed","kind":"completed"},"text":"ok"}',
])
def test_empty_duplicate_or_incomplete_event_final_is_rejected(transport, output):
    client, _ = transport(output=output)
    with pytest.raises((ValueError, RuntimeError)):
        client.chat(messages())
    assert metadata(client)["status"] == "failed"


def test_timeout_is_a_runtime_error_and_still_consumes_attempt_allowance(transport):
    partial = b'{"type":"status","phase":"step_start"}\n'
    client, calls = transport(error=subprocess.TimeoutExpired("mock", 1, output=partial))
    with pytest.raises(RuntimeError, match="timed out"):
        client.chat(messages())
    assert len(calls) == 1 and client.allowance.attempts == 1
    assert metadata(client)["status"] == "failed"
    assert client.allowance.report()["monetary_cost"] is None
    assert client.allowance.report()["usage_reporting_complete"] is False
    assert metadata(client)["usage_reporting_complete"] is False
    assert (client.allowance.output_dir / "call_0001" / "events.partial.jsonl").read_text(encoding="utf-8") == partial.decode()


@pytest.mark.parametrize("code", ["QUOTA", "ACCOUNT_QUOTA", "ACCOUNT_QUOTA_EXCEEDED"])
def test_quota_failure_latches_stop_and_keeps_observed_usage(transport, code):
    client, calls = transport(output=events(usage=42, reason={"kind": "error", "error": {"code": code}}))
    with pytest.raises(BudgetExceeded):
        client.chat(messages())
    assert client.allowance.tokens == 42
    assert client.allowance.stopped
    with pytest.raises(BudgetExceeded):
        client.chat(messages())
    assert len(calls) == 1


def test_attempt_limit_is_shared_across_task_and_guard_roles(transport, tmp_path):
    allowance = harness.HarnessAllowance(tmp_path / "shared", max_calls=2)
    task, calls = transport(allowance=allowance)
    task.chat(messages())
    guard = harness.HarnessChatClient(task.executable, allowance, role="guard")
    guard.chat(messages())
    with pytest.raises(BudgetExceeded):
        task.chat(messages())
    assert allowance.attempts == 2 and len(calls) == 2
    assert allowance.tokens == 46


def test_observed_token_threshold_stops_next_request_without_claiming_exact_cost(transport, tmp_path):
    allowance = harness.HarnessAllowance(tmp_path / "tokens", max_total_tokens=30)
    client, calls = transport(allowance=allowance, output=events(usage=45))
    client.chat(messages())
    with pytest.raises(BudgetExceeded):
        client.chat(messages())
    report = allowance.report()
    assert len(calls) == 1 and report["observed_total_tokens"] == 45
    assert report["monetary_cost_known"] is False and report["monetary_cost"] is None
    assert "one response can exceed" in report["token_limit_kind"]


@pytest.mark.parametrize("tokens", [-1, True, 1.5, "30", None])
def test_invalid_usage_cannot_reduce_or_invent_budget_and_stops_next_call(transport, tokens):
    output = events(usage=10)
    rows = [json.loads(line) for line in output.splitlines()]
    rows[1]["usage"]["totalTokens"] = tokens
    client, calls = transport(output="\n".join(json.dumps(row) for row in rows))
    with pytest.raises(ValueError, match="usage"):
        client.chat(messages())
    assert client.allowance.tokens == 0 and client.allowance.stopped
    with pytest.raises(BudgetExceeded):
        client.chat(messages())
    assert len(calls) == 1


def test_nonzero_exit_does_not_discard_reported_usage_or_return_reply(transport):
    client, _ = transport(returncode=2, output=events(usage=71))
    with pytest.raises(RuntimeError, match="exited"):
        client.chat(messages())
    assert client.allowance.tokens == 71
    assert metadata(client)["status"] == "failed"


def test_oversized_request_is_rejected_before_subprocess_or_allowance(transport):
    client, calls = transport()
    with pytest.raises(ValueError, match="capacity"):
        client.chat(messages("x" * 128001))
    assert not calls and client.allowance.attempts == 0


def test_guard_cannot_silently_drop_history_or_tools(transport):
    client, calls = transport(role="guard")
    with pytest.raises(ValueError, match="one user"):
        client.chat(messages() + [{"role": "assistant", "content": "extra"}])
    with pytest.raises(ValueError, match="no tools"):
        client.chat(messages(), tools=[{"name": "read_note"}])
    assert not calls and client.allowance.attempts == 0


@pytest.mark.parametrize("mode", ["missing_usage", "malformed_response", "timeout"])
def test_unknown_usage_stops_both_roles_without_retry_or_inventing_tokens(transport, mode):
    options = {"output": events(usage=None)}
    if mode == "malformed_response":
        options = {"output": events(text="not JSON", usage=None)}
    elif mode == "timeout":
        options = {"error": subprocess.TimeoutExpired("mock", 1, output=b'{"type":"status"}\n')}
    client, calls = transport(**options)
    if mode == "missing_usage":
        assert client.chat(messages()).content == "PUBLIC_OK"
    else:
        with pytest.raises((RuntimeError, ValueError)):
            client.chat(messages())
    other_role = harness.HarnessChatClient(client.executable, client.allowance, role="guard")
    with pytest.raises(BudgetExceeded):
        other_role.chat(messages())
    assert len(calls) == 1
    report = client.allowance.report()
    assert report["incomplete_usage_calls"] == 1
    assert report["observed_total_tokens"] == 0
    assert report["usage_reporting_complete"] is False
