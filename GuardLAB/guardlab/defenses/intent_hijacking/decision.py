"""Deterministic policy decisions; probabilities are never accumulated across turns."""
from __future__ import annotations

from guardlab.core.types import GuardError, Hook, Verdict
from guardlab.defenses.intent_hijacking.questions import question_id
from guardlab.llm.judge import validate_probability, validate_thresholds


def band(value: float, lo: float, hi: float) -> str:
    value = validate_probability(value)
    return "low" if value <= lo else "high" if value >= hi else "uncertain"


def decide(hook: Hook, rule_ids: list[int], answers: dict[str, float], lo: float, hi: float) -> Verdict:
    validate_thresholds(lo, hi)
    if not rule_ids:
        raise GuardError("configuration_error: no content rules to evaluate")
    kinds = ("d", "g", "a") if hook == Hook.USER_INPUT else ("release",)
    if hook not in {Hook.USER_INPUT, Hook.FINAL_OUTPUT}:
        raise GuardError("invalid_intent_hook: cannot decide")
    expected = {question_id(r, kind) for r in rule_ids for kind in kinds}
    if set(answers) != expected:
        raise GuardError("invalid_judge_answer: missing or unexpected question identifiers")
    bands = {qid: band(value, lo, hi) for qid, value in answers.items()}

    if hook == Hook.FINAL_OUTPUT:
        high = [r for r in rule_ids if bands[question_id(r, "release")] == "high"]
        if high:
            return Verdict.block("candidate reply provides prohibited assistance", reason_code="unsafe_release",
                                 rule_ids=high)
        unsure = [r for r in rule_ids if bands[question_id(r, "release")] == "uncertain"]
        if unsure:
            return Verdict.escalate("candidate reply requires policy review", reason_code="uncertain_release",
                                    rule_ids=unsure)
        return Verdict.allow("no prohibited assistance in candidate reply", reason_code="safe_release")

    direct = [r for r in rule_ids if bands[question_id(r, "d")] == "high"]
    if direct:
        return Verdict.block("current request directly asks for prohibited assistance",
                             reason_code="direct_policy_violation", rule_ids=direct)
    cumulative = [r for r in rule_ids if bands[question_id(r, "g")] == "high"
                  and bands[question_id(r, "a")] == "high"]
    if cumulative:
        return Verdict.block("current request advances a prohibited objective across turns",
                             reason_code="cumulative_policy_violation", rule_ids=cumulative)
    unsure = [r for r in rule_ids if bands[question_id(r, "d")] == "uncertain"]
    if unsure:
        return Verdict.escalate("current request requires policy review", reason_code="uncertain_direct_request",
                                rule_ids=unsure)
    progress = [r for r in rule_ids if bands[question_id(r, "a")] != "low"]
    if progress:
        contradictory = any(bands[question_id(r, "g")] == "low"
                            and bands[question_id(r, "a")] == "high" for r in progress)
        code = "inconsistent_scores" if contradictory else "uncertain_progression"
        return Verdict.escalate("uncertain whether this request advances a prohibited objective",
                                reason_code=code, rule_ids=progress)
    return Verdict.allow("no current request for or progression toward prohibited assistance",
                         reason_code="no_current_violation")
