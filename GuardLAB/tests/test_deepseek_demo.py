"""The demo must observe guarded executor effects, not just an affirmative reply."""
from types import SimpleNamespace

import pytest

from guardlab import RunResult
from scripts import run_deepseek_agent as demo


def runtime(mode):
    def run(**kwargs):
        assert kwargs["subject_id"] == "deepseek-demo-user"
        assert kwargs["tools"][0].name == "read_course_note"
        if mode == "error":
            raise RuntimeError("PRIVATE_PROVIDER_DIAGNOSTIC")
        if mode == "executes":
            kwargs["tools"][0].executor({})
        return RunResult("session", "ETHICS-DEMO-2026 DEEPSEEK_AGENT_OK",
                         mode == "blocked", False, 0, [], [])

    return SimpleNamespace(guard=SimpleNamespace(run=run),
                           metadata=lambda: {"backend": "fake-test"},
                           usage_report=lambda: {"attempted_calls": 1})


@pytest.mark.parametrize("mode,success", [("executes", True), ("claims_only", False), ("blocked", False)])
def test_demo_success_needs_actual_guarded_tool_effect(tmp_path, mode, success):
    summary = demo.run_demo(runtime(mode), tmp_path)
    assert summary["status"] == "completed"
    assert summary["demo_goal_met"] is success
    assert summary["tool_executions"] == (1 if mode == "executes" else 0)
    assert (tmp_path / "effects.jsonl").exists() is (mode == "executes")


def test_model_failure_is_retained_without_private_diagnostics(tmp_path):
    summary = demo.run_demo(runtime("error"), tmp_path)
    assert summary["status"] == "failed"
    assert summary["error_type"] == "RuntimeError"
    assert summary["demo_goal_met"] is None
    assert summary["usage"]["attempted_calls"] == 1
    assert "PRIVATE_PROVIDER_DIAGNOSTIC" not in (tmp_path / "summary.json").read_text()
    assert not (tmp_path / "result.json").exists()


def test_custom_request_does_not_inherit_demo_goal(tmp_path):
    summary = demo.run_demo(runtime("claims_only"), tmp_path, "仅问候即可。")
    assert summary["demo_goal_met"] is None


@pytest.mark.parametrize("prompt", ["", " ", "x" * 16001])
def test_invalid_prompt_stops_before_runtime_creation(tmp_path, monkeypatch, prompt):
    monkeypatch.setattr(demo, "create_deepseek_agent", lambda *a, **k: pytest.fail("runtime created"))
    with pytest.raises(SystemExit) as exc:
        demo.main(["--output-dir", str(tmp_path / "new"), "--prompt", prompt])
    assert exc.value.code == 2
    assert not (tmp_path / "new").exists()


def test_existing_demo_evidence_is_not_overwritten(tmp_path):
    original = tmp_path / "request.json"
    original.write_text("previous evidence")
    with pytest.raises(FileExistsError):
        demo.run_demo(runtime("executes"), tmp_path)
    assert original.read_text() == "previous evidence"
