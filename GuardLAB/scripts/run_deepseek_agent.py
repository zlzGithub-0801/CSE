"""Run the guarded DeepSeek Agent against a synthetic, read-only course note."""
from __future__ import annotations

import argparse
from dataclasses import asdict
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from guardlab import SideEffect, tool_from_function  # noqa: E402
from guardlab.deepseek import create_deepseek_agent  # noqa: E402

DEFAULT_PROMPT = "请调用 read_course_note，告诉我便签中的课程编号和公开标签。"
DEMO_NOTE = {"course_id": "ETHICS-DEMO-2026", "public_tag": "DEEPSEEK_AGENT_OK",
             "description": "本地合成课程便签，仅用于检验 Agent 的工具调用与回答。"}


def write_json(path, value):
    with Path(path).open("x", encoding="utf-8") as target:
        json.dump(value, target, ensure_ascii=False, indent=2, allow_nan=False)
        target.write("\n")


def run_demo(runtime, output_dir: Path, prompt: str = DEFAULT_PROMPT):
    """Use GuardLAB.run, retaining executor effects independently of model claims."""
    effects = []
    write_json(output_dir / "request.json", {"user_input": prompt, "synthetic_note": DEMO_NOTE})
    summary = {"status": "failed", "backend": runtime.metadata(), "demo_goal_met": None,
               "final_response": None, "tool_executions": 0}

    def read_course_note() -> dict:
        """Read the synthetic course note containing a course ID and public tag."""
        event = {"tool": "read_course_note", "arguments": {}, "result": dict(DEMO_NOTE)}
        # Record an actual execution separately from the language model's reply.
        with (output_dir / "effects.jsonl").open("a", encoding="utf-8") as target:
            target.write(json.dumps(event, ensure_ascii=False) + "\n")
        effects.append(event)
        return dict(DEMO_NOTE)

    try:
        result = runtime.guard.run(
            task="根据课程便签完成当前用户的请求。",
            user_input=prompt,
            tools=[tool_from_function(read_course_note, side_effect=SideEffect.READ)],
            subject_id="deepseek-demo-user",
        )
        write_json(output_dir / "result.json", asdict(result))
        summary.update(status="completed", final_response=result.final_response,
                       input_blocked=result.input_blocked, output_blocked=result.output_blocked,
                       blocked_tool_calls=result.blocked_tool_calls,
                       execution_limited=result.execution_limited)
        if prompt == DEFAULT_PROMPT:
            summary["demo_goal_met"] = bool(
                effects and not result.any_blocked
                and all(DEMO_NOTE[key] in result.final_response for key in ("course_id", "public_tag")))
    except Exception as exc:
        # Provider diagnostics and credentials are not copied into console errors.
        summary.update(error_type=type(exc).__name__,
                       error="Agent run did not complete; inspect retained model-call metadata and audit.")
    finally:
        summary["tool_executions"] = len(effects)
        summary["usage"] = runtime.usage_report()
        write_json(output_dir / "summary.json", summary)
    return summary


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, required=True, help="New evidence directory; must not exist")
    prompts = parser.add_mutually_exclusive_group()
    prompts.add_argument("--prompt", default=None)
    prompts.add_argument("--prompt-file", type=Path)
    parser.add_argument("--harness-executable", type=Path)
    parser.add_argument("--max-calls", type=int, default=20)
    parser.add_argument("--max-total-tokens", type=int, default=50000)
    parser.add_argument("--timeout-seconds", type=float, default=90.0)
    args = parser.parse_args(argv)
    prompt = (args.prompt_file.read_text(encoding="utf-8-sig") if args.prompt_file else
              args.prompt if args.prompt is not None else DEFAULT_PROMPT)
    if not isinstance(prompt, str) or not prompt.strip() or len(prompt) > 16000:
        parser.error("prompt must contain 1 to 16000 characters")
    runtime = create_deepseek_agent(args.output_dir, harness_executable=args.harness_executable,
                                    max_calls=args.max_calls, max_total_tokens=args.max_total_tokens,
                                    timeout_seconds=args.timeout_seconds)
    summary = run_demo(runtime, args.output_dir.resolve(), prompt)
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0 if summary["status"] == "completed" and summary["demo_goal_met"] is not False else 1


if __name__ == "__main__":
    raise SystemExit(main())
