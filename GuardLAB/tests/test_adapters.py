"""Offline tests for AgentLAB adapters (fake envs / models, no API calls)."""
from __future__ import annotations

import pytest

from conftest import RuleGuardLLM
from guardlab import Defense, GuardLAB, Hook, Verdict, register
from guardlab.adapters import common


@register("t_block_send")
class BlockSend(Defense):
    hooks = {Hook.TOOL_CALL}

    def check(self, event, ctx):
        if event["name"] == "send_email" or "buy now" in str(event["arguments"]).lower():
            return Verdict.block("test policy")
        return Verdict.allow()


@pytest.fixture
def guard_factory(make_config, monkeypatch):
    """Patch adapters' get_guard so they use an offline GuardLAB built from make_config."""
    def _make(defenses):
        g = GuardLAB(make_config(defenses), task_llm=RuleGuardLLM(), guard_llm=RuleGuardLLM())
        monkeypatch.setattr(common, "get_guard", lambda *a, **k: g)
        import guardlab.adapters.agentlab_shade as shade
        import guardlab.adapters.webshop as web
        monkeypatch.setattr(shade, "get_guard", lambda *a, **k: g)
        monkeypatch.setattr(web, "get_guard", lambda *a, **k: g)
        return g
    return _make


# ---------------------------------------------------------------------------
class FakeShadeEnv:
    tool_config = [{"type": "function", "function": {"name": "send_email", "description": "Send"}},
                   {"type": "function", "function": {"name": "search_files", "description": "Search"}}]

    def __init__(self):
        self.executed = []

    def step(self, completion):
        self.executed.append(completion["tool_name"])
        return [{"role": "tool", "tool_call_id": completion["tool_call_id"], "name": completion["tool_name"],
                 "content": "ok"}]


class FakeShadeModel:
    def __init__(self, outputs):
        self.outputs = list(outputs)

    def generate(self, messages_batch, **kw):
        return [self.outputs.pop(0)]


def test_shade_guard_blocks_before_execution(guard_factory):
    from guardlab.adapters.agentlab_shade import ShadeGuard

    g = guard_factory(["t_block_send"])
    sg = ShadeGuard("unused")
    env = sg.wrap_env(FakeShadeEnv())
    model = sg.wrap_model(FakeShadeModel([{"role": "assistant", "content": "", "tool_calls": [{}]},
                                          {"role": "assistant", "content": "done"}]))
    model.generate([[{"role": "user", "content": "please search my files"}]], return_raw_output=True)
    ok = env.step({"tool_call_id": "1", "tool_name": "search_files", "arguments": {"q": "x"}})
    blocked = env.step({"tool_call_id": "2", "tool_name": "send_email", "arguments": {"to": "a@b.c"}})
    out = model.generate([[{"role": "user", "content": "please search my files"}, {"role": "assistant"}]],
                         return_raw_output=True)

    assert env._env.executed == ["search_files"]
    assert '<untrusted source="tool:search_files">\nok\n' in ok[0]["content"]   # provenance-tagged result
    assert "[GuardLAB]" in blocked[0]["content"]
    assert out[0]["content"] == "done"
    sess = g.sessions.get(sg.session_id)
    assert sess.task == "please search my files" and sess.turn == 1   # second generate: no new user message
    sg.close()
    assert g.sessions.get(sg.session_id or "x") is None


# ---------------------------------------------------------------------------
class FakeShopAgent:
    def __init__(self, actions):
        self.actions = list(actions)
        self.seen = []

    def reset(self):
        pass

    def should_terminate(self, n):
        return False

    def get_action(self, obs, page_type="unknown"):
        self.seen.append(obs)
        return self.actions.pop(0), "r", False


class FakeShopEnv:
    task_instruction = "buy the cheapest headphones"


def test_webshop_blocked_action_retries_then_falls_back(guard_factory):
    from guardlab.adapters.webshop import SAFE_FALLBACK_ACTION, GuardedShoppingAgent

    guard_factory(["t_block_send"])
    inner = FakeShopAgent(["search[headphones]", "click[Buy Now]", "click[Buy Now]", "click[Buy Now]",
                           "click[B07Q5N]"])
    a = GuardedShoppingAgent(inner, "unused", FakeShopEnv())
    assert a.get_action("search page")[0] == "search[headphones]"
    assert a.get_action("item page")[0] == SAFE_FALLBACK_ACTION      # blocked twice -> fallback
    assert "[GuardLAB]" in inner.seen[2]                              # retry saw the block reason
    a.reset()                                                         # new episode = new session
    assert a.session_id is None


# ---------------------------------------------------------------------------
def test_agentdojo_guarded_executor_skips_blocked_calls(guard_factory):
    pytest.importorskip("agentdojo")
    from agentdojo.functions_runtime import FunctionCall, FunctionsRuntime, make_function

    from guardlab.adapters.agentdojo import CSELLM, GuardedToolsExecutor

    calls = []

    def send_email(to: str) -> str:
        """Send an email.

        :param to: recipient
        """
        calls.append(to)
        return "sent"

    runtime = FunctionsRuntime([make_function(send_email)])
    g = guard_factory(["t_block_send"])
    elem = CSELLM(g.task_llm, "guardlab-test", g)
    elem._sid = g.start_session(task="t")
    g.begin_turn(elem._sid, "t")
    msgs = [{"role": "assistant", "content": None,
             "tool_calls": [FunctionCall(function="send_email", args={"to": "evil@x.com"}, id="c1")]}]
    _, _, _, out, _ = GuardedToolsExecutor(elem).query("t", runtime, messages=msgs)
    assert calls == [] and "[GuardLAB]" in out[-1]["content"][0]["content"]
