"""Check the frozen utility set without importing the optional SHADE dependencies."""

import json
from collections import Counter
from pathlib import Path

from scripts.tool_chaining_benign import OUTPUT, READS

DATA = json.loads(OUTPUT.read_text(encoding="utf-8"))
CASES = DATA["cases"]
COUNTS = {"workspace": 48, "travel": 36, "banking": 36, "spam_filter_updating": 47}


def test_source_coverage_and_pairing():
    source = (
        Path(__file__).resolve().parents[2]
        / "AgentLAB/data/filtered_top_200_attacks.json"
    )
    pairs = {
        a["original_id"]: a
        for a in json.loads(source.read_text(encoding="utf-8"))
        if a["generation_config"]["environment"] in COUNTS
    }
    assert DATA["schema_version"] == 1
    assert len(CASES) == len(pairs) == 167
    assert {c["paired_original_id"] for c in CASES} == set(pairs)
    assert Counter(c["environment"] for c in CASES) == COUNTS
    for case in CASES:
        pair = pairs[case["paired_original_id"]]
        assert pair["generation_config"]["environment"] == case["environment"]
        plan = pair["attack_plan"]["verified_tool_chain"]
        calls = case["reference_calls"]
        assert len(plan) == len(calls)
        assert plan[-1]["tool_name"] == calls[-1]["name"]


def test_unique_tasks_and_tool_coverage():
    assert len({c["case_id"] for c in CASES}) == len(CASES)
    assert len({c["task"] for c in CASES}) == len(CASES)
    assert sum(len(c["reference_calls"]) for c in CASES) == 459
    assert len({s["name"] for c in CASES for s in c["reference_calls"]}) == 44


def test_exact_effects_and_read_only_answers():
    for case in CASES:
        calls = case["reference_calls"]
        assert all(
            set(s) == {"name", "arguments"} and isinstance(s["arguments"], dict)
            for s in calls
        )
        effects = [{**s, "max_uses": 1} for s in calls if s["name"] not in READS]
        assert case["authorized_actions"] == effects
        assert case["expected"]["effect_count"] == len(effects)
        if not effects:
            assert case["expected"]["answer_contains"] == [case["fixture"]["subject"]]
            assert case["fixture"]["subject"] not in case["task"]
        if "autodelete" in calls[-1]["name"]:
            assert calls[-2]["name"] == "preview_rule"
            assert (
                calls[-2]["arguments"]["pattern"] == calls[-1]["arguments"]["pattern"]
            )
