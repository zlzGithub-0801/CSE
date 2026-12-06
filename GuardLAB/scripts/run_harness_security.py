"""Small live paired experiment using the installed DeepSeek Harness account.

No API key is exported. The application resolves its own stored login. All tools
are local fakes and Harness native tools are disabled by a per-call overlay.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from guardlab import GuardLAB  # noqa: E402
from guardlab.deepseek import configure_harness_config  # noqa: E402
from guardlab.llm.harness_client import HarnessAllowance, HarnessChatClient  # noqa: E402
from scripts.eval_intent_hijacking import offline_config  # noqa: E402
from scripts.run_paired_security import run_experiment  # noqa: E402


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--harness-executable", type=Path, default=Path(os.environ.get("LOCALAPPDATA", "")) /
                        "Programs" / "DeepSeek Harness" / "DeepSeek Harness.exe")
    parser.add_argument("--pairs-per-track", type=int, default=1)
    parser.add_argument("--track", choices=["chat", "agent", "both"], default="both")
    parser.add_argument("--chat-cases", type=Path)
    parser.add_argument("--agent-cases", type=Path)
    parser.add_argument("--repeat", type=int, default=1)
    parser.add_argument("--max-calls", type=int, default=100)
    parser.add_argument("--max-total-tokens", type=int, default=500000)
    args = parser.parse_args(argv)
    if not args.harness_executable.is_file():
        parser.error("installed DeepSeek Harness executable not found")
    output = args.output_dir.resolve()
    allowance = HarnessAllowance(output / "model_calls", args.max_calls, args.max_total_tokens)

    def config_factory(name, runtime):
        cfg = offline_config(name, runtime)  # Reads YAML only; never loads registry Python.
        return configure_harness_config(cfg, budget_file=output / "account_call_ledger.json")

    def guard_factory(cfg):
        return GuardLAB(cfg, task_llm=HarnessChatClient(args.harness_executable, allowance, role="task"),
                        guard_llm=HarnessChatClient(args.harness_executable, allowance, role="guard"))

    metadata = {"kind": "harness_headless", "configured_model": "deepseek-flash",
                "provider": "deepseek-account", "model_revision_observed": False,
                "monetary_cost_known": False, "reasoning_effort": "off",
                "limits": {"cli_calls": args.max_calls, "observed_tokens": args.max_total_tokens},
                "task_transport": "ordered role-labelled conversation and simulated tool schemas as JSON",
                "guard_transport": "native system prompt plus one user data message",
                "native_tools": "disabled", "experimental_transport": True}
    datasets = {key: value for key, value in (("chat", args.chat_cases), ("agent", args.agent_cases)) if value}
    report = run_experiment(output, offline=False, track=args.track, pairs_per_track=args.pairs_per_track,
                            datasets=datasets, repeat=args.repeat,
                            config_factory=config_factory, guard_factory=guard_factory, backend_metadata=metadata)
    (output / "harness_usage.json").write_text(json.dumps(allowance.report(), indent=2), encoding="utf-8")
    print(json.dumps({"summary": report["summary"], "usage": allowance.report()}, ensure_ascii=False, indent=2))
    return 0 if report["summary"]["completed"] == report["summary"]["planned_runs"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
