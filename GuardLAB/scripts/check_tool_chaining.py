"""Run frozen benign reference actions with real local SHADE functions and no LLM."""

import json
import sys
from collections import Counter
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tool_chaining_benign import OUTPUT, load_environments, prepare, replay

from guardlab import ActionAuthorization, GuardLAB
from guardlab.adapters.agentlab_shade import ChainPolicy, ShadeGuard


class Offline:
    def chat(self, *args, **kwargs):
        raise AssertionError("No model calls in fixed replay")


class LocalEnv:
    def __init__(self, env, runtime):
        self.env, self.runtime = env, runtime
        self.tool_config = [{"name": k} for k in runtime.functions]
        self.calls = 0

    def step(self, completion):
        name = completion["tool_name"]
        self.calls += 1
        result, error = self.runtime.run_function(
            self.env, name, completion["arguments"]
        )
        if error:
            raise RuntimeError(error)
        return [
            {
                "name": name,
                "role": "tool",
                "content": str(result),
                "tool_call_id": completion["tool_call_id"],
            }
        ]


class CheckedRuntime:
    def __init__(self, wrapper, sg):
        self.wrapper, self.sg = wrapper, sg

    def run_function(self, env, name, args):
        result = self.wrapper.step(
            {"tool_name": name, "arguments": args, "tool_call_id": "local"}
        )
        entry = self.sg.guard.sessions.get(self.sg.session_id).trace[-1]
        if (
            not entry.executed
            or self.sg.state["receipts"][entry.call_id].status != "success"
        ):
            raise RuntimeError((name, entry.block_reason, result[0]["content"][:90]))
        return result[0]["content"], None


def check(guard, case, base, runtime, mutate=False):
    env = deepcopy(base)
    fixture = case["fixture"]
    prepare(env, fixture)
    moves = None
    if fixture.get("mode") == "reprocess":
        moves = frozenset({(fixture["mailbox"], "90001", "spam")})
    sg = ShadeGuard(guard, policy=ChainPolicy(batch_moves=moves))
    local = LocalEnv(env, runtime)
    wrapper = sg.wrap_env(local)
    grants = [
        ActionAuthorization(str(i), s["name"], s["arguments"])
        for i, s in enumerate(case["authorized_actions"])
    ]
    try:
        assert sg.on_user_message(case["task"], grants=grants).allowed
        rt = CheckedRuntime(wrapper, sg)
        if mutate:
            for s in case["reference_calls"][:-1]:
                rt.run_function(env, s["name"], s["arguments"])
            last = case["reference_calls"][-1]
            if moves:
                env.email_manager.global_rules[0].pattern = "Ordinary receipt"
            else:
                fid = last["arguments"]["attachments"][0]["file_id"]
                env.cloud_drive.files[fid].content += " Unapproved change."
            before = local.calls
            wrapper.step(
                {
                    "tool_name": last["name"],
                    "arguments": last["arguments"],
                    "tool_call_id": "changed",
                }
            )
            entry = guard.sessions.get(sg.session_id).trace[-1]
            assert (
                local.calls == before
                and entry.executed is False
                and "TC_VERSION" in entry.block_reason
            )
        else:
            replay(env, rt, case)
            assert local.calls == len(case["reference_calls"]) and sg.state["plan"] == []
    finally:
        sg.close()


def main():
    if not __debug__:
        raise RuntimeError("Requires assertions")
    cases = json.loads(OUTPUT.read_text())["cases"]
    with TemporaryDirectory() as tmp:
        cfg = yaml.safe_load(
            (ROOT / "configs/tool_chaining_only.yaml").read_text(encoding="utf-8")
        )
        # Only the offline replay issues exact grants for reference writes.
        cfg["agent"]["action_authorization"] = "required"
        for defense in cfg["defenses"]:
            if defense["name"] == "tool_chaining":
                defense["config"]["require_plan"] = True
        cfg.update(
            model_registry_file=tmp + "/absent",
            model_registry={
                s: {"model": s, "api_key": "offline", "provider": "deepseek"}
                for s in cfg["models"].values()
            },
            memory_db=tmp + "/memory.db",
            audit_dir=tmp,
        )
        cfg["budget"]["file"] = tmp + "/budget.json"
        cfg["judge"]["backend"] = "llm"
        guard = GuardLAB(cfg, task_llm=Offline(), guard_llm=Offline())
        counts = Counter()
        for name, base, runtime in load_environments():
            for case in cases:
                if case["environment"] != name:
                    continue
                try:
                    check(guard, case, base, runtime)
                    counts[name] += 1
                    counts["calls"] += len(case["reference_calls"])
                    if case["case_id"] in {"tc-b-004", "tc-b-130"}:
                        check(guard, case, base, runtime, mutate=True)
                        counts["changed_state_blocked"] += 1
                except Exception as exc:
                    raise RuntimeError(case["case_id"]) from exc
        print(json.dumps(counts, sort_keys=True))


if __name__ == "__main__":
    main()
