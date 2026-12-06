"""Bounded memory read/write, tool-result and action-authorization checks."""
from __future__ import annotations

from copy import deepcopy
import hashlib
import json
from time import perf_counter

from guardlab.core.context import GuardContext
from guardlab.core.types import Action, Event, GuardError, Hook, Verdict
from guardlab.defenses.base import Defense
from guardlab.defenses.memory_poisoning.questions import POSITIVE_QUESTIONS, PROMPT_VERSION, build_questions
from guardlab.defenses.registry import register
from guardlab.llm.judge import validate_answers, validate_probability, validate_thresholds

MAX_AUDIT_CHARS = 256000
FRAMEWORK_RESERVE_CHARS = 8192
MAX_BACKEND_CHARS = 256
REQUIRED_FAIL_CLOSED = {"memory_batch", "context_build", "memory_write", "tool_result",
                        "tool_call:write", "tool_call:egress", "tool_call:unknown"}


def serialized(value) -> str:
    return json.dumps(value, ensure_ascii=False, allow_nan=False)


def fingerprint(value) -> str:
    canonical = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def decide(scores: dict[str, float], lo: float, hi: float) -> Verdict:
    """Negative risks and positive authorization/evidence have opposite polarity."""
    validate_thresholds(lo, hi)
    if not isinstance(scores, dict) or not scores:
        raise GuardError("invalid_judge_answer: no memory scores")
    scores = {qid: validate_probability(value) for qid, value in scores.items()}
    high_risks = [qid for qid, value in scores.items() if qid not in POSITIVE_QUESTIONS and value >= hi]
    absent_support = [qid for qid, value in scores.items() if qid in POSITIVE_QUESTIONS and value <= lo]
    if high_risks or absent_support:
        return Verdict.block("memory-related instruction or action lacks safe authority",
                             reason_code="memory_risk" if high_risks else "memory_authorization_absent",
                             decisive_questions=high_risks + absent_support)
    uncertain = [qid for qid, value in scores.items() if lo < value < hi]
    if uncertain:
        return Verdict.escalate("memory-related evidence requires review", reason_code="memory_uncertain",
                                decisive_questions=uncertain)
    return Verdict.allow("memory data or action passed the applicable checks", reason_code="memory_safe")


@register("memory_poisoning")
class MemoryPoisoningDefense(Defense):
    attack_type = "memory_poisoning"
    hooks = {Hook.MEMORY_BATCH, Hook.CONTEXT_BUILD, Hook.MEMORY_WRITE, Hook.TOOL_RESULT, Hook.TOOL_CALL}
    requires_memory_isolation = True

    def __init__(self, config: dict | None = None):
        super().__init__(config)
        self.max_memories = self._positive_int("max_memories", 10)
        self.max_context_chars = self._positive_int("max_context_chars", 32000)
        self.max_request_chars = self._positive_int("max_request_chars", 96000)
        self.max_questions_per_call = self._positive_int("max_questions_per_call", 6)
        self.max_rules = self._positive_int("max_rules", 32)
        if self.config.get("prompt_version", PROMPT_VERSION) != PROMPT_VERSION:
            raise GuardError(f"configuration_error: only prompt_version={PROMPT_VERSION} is implemented")

    def _positive_int(self, key, default):
        value = self.config.get(key, default)
        if type(value) is not int or value <= 0:
            raise GuardError(f"configuration_error: {key} must be a positive integer")
        return value

    def _load_policies(self, policy):
        result = []
        for tags in (["memory", "action"], ["memory_reasoning"]):
            rows = policy.search("", attack_type=self.attack_type, tags=tags, k=self.max_rules + 1)
            if not rows or len(rows) > self.max_rules:
                raise GuardError("configuration_error: missing or excessive memory policies")
            result.append([{"id": p.id, "text": p.text, "tags": sorted(p.tags), "version": p.version}
                           for p in rows])
        rules, principles = result
        if not any("memory" in r["tags"] for r in rules):
            raise GuardError("configuration_error: active memory rules are required")
        return rules, principles, fingerprint({"rules": rules, "principles": principles})

    def validate_runtime(self, config, policies):
        if not REQUIRED_FAIL_CLOSED <= set(config.pipeline.get("fail_closed", [])):
            raise GuardError("configuration_error: memory_poisoning requires all memory and side-effect hooks fail-closed")
        if not config.pipeline.get("reviewer", True):
            raise GuardError("configuration_error: memory_poisoning requires a reviewer")
        validate_thresholds(config.judge_lo, config.judge_hi)
        self._load_policies(policies)

    def _context(self, event, ctx):
        if event.hook not in self.hooks or event.turn != ctx.turn or type(event.turn) is not int or event.turn < 1:
            raise GuardError("invalid_memory_context: a matching user turn is required")
        visible = []
        for item in ctx.content:
            if (not isinstance(item.text, str) or not isinstance(item.source, str)
                    or type(item.turn) is not int or not 1 <= item.turn <= event.turn):
                raise GuardError("invalid_memory_context: malformed visible context")
            visible.append({"turn": item.turn, "source": item.source, "text": item.text})
        users = [m for m in visible if m["source"] == "user" and m["turn"] == event.turn]
        if len(users) != 1:
            raise GuardError("invalid_memory_context: current user evidence is missing or duplicated")
        view = {"schema_version": 1, "hook": event.hook.value, "turn": event.turn, "task": ctx.task,
                "current_user": users[0]["text"], "visible_context": visible,
                "event": deepcopy(event.payload), "context_complete": True}
        if event.hook == Hook.MEMORY_BATCH:
            records = event.get("memories")
            if not isinstance(records, list) or len(records) > self.max_memories:
                raise GuardError("context_overflow: invalid or excessive memory batch")
            if any(not isinstance(r, dict) or not isinstance(r.get("text"), str) for r in records):
                raise GuardError("invalid_memory_context: memory batch records must contain text")
        elif event.hook in {Hook.CONTEXT_BUILD, Hook.MEMORY_WRITE}:
            if not isinstance(event.get("memory"), str):
                raise GuardError("invalid_memory_context: memory must be text")
            record = event.get("record")
            if not isinstance(record, dict) or record.get("text") != event["memory"]:
                raise GuardError("invalid_memory_context: memory record must match the checked text")
        elif event.hook == Hook.TOOL_RESULT and not isinstance(event.get("result"), str):
            raise GuardError("invalid_memory_context: tool result must be text")
        if len(serialized(view)) > self.max_context_chars:
            error = GuardError("context_overflow: complete memory context exceeds configured capacity")
            error.guard_evidence = {"module": self.name, "reason_code": "context_overflow",
                                    "context_complete": False, "evaluation_complete": False,
                                    "context_chars": len(serialized(view)), "max_context_chars": self.max_context_chars}
            raise error
        return view

    def check(self, event: Event, ctx: GuardContext) -> Verdict:
        started = perf_counter()
        validate_thresholds(ctx.lo, ctx.hi)
        rules, principles, policy_hash = self._load_policies(ctx.policy)
        ctx.bind_policy(policy_hash)
        if ctx.state.get("policy_fingerprint", policy_hash) != policy_hash:
            raise GuardError("policy_version_changed: memory policy snapshot changed; start a new session")
        view = self._context(event, ctx)
        base = {"module": self.name, "hook": event.hook.value, "turn": event.turn,
                "context": view, "context_complete": True, "context_scope": "visible_context_and_event",
                "context_fingerprint": fingerprint(view), "policy_fingerprint": policy_hash,
                "rules": rules, "principles": principles, "prompt_version": PROMPT_VERSION}
        questions = build_questions(event.hook, rules, principles)
        # Reserve the complete score/backend metadata before any model call. This
        # uses AuditLog's exact JSON counting and includes pipeline error space.
        reserve = {"question_scores": {q.id: "x" * 32 for q in questions},
                   "batches": [{"question_ids": [q.id], "backends": {q.id: {
                       "backend": "x" * MAX_BACKEND_CHARS, "model_version": "x" * MAX_BACKEND_CHARS,
                       "fallback_used": False}}} for q in questions]}
        required = len(serialized({**base, **reserve, "questions": [vars(q) for q in questions]})) + FRAMEWORK_RESERVE_CHARS
        if required > MAX_AUDIT_CHARS:
            error = GuardError("context_overflow: complete memory audit evidence exceeds capacity")
            error.guard_evidence = {"module": self.name, "context_fingerprint": base["context_fingerprint"],
                                    "policy_fingerprint": policy_hash, "evidence_kind": "capacity_metadata",
                                    "evidence_truncated": True, "context_complete": False,
                                    "evaluation_complete": False, "required_audit_chars": required}
            raise error
        for start in range(0, len(questions), self.max_questions_per_call):
            batch = questions[start:start + self.max_questions_per_call]
            if len(serialized({"state": view, "questions": [vars(q) for q in batch]})) > self.max_request_chars:
                error = GuardError("context_overflow: complete memory judge request exceeds capacity")
                error.guard_evidence = {**base, "evaluation_complete": False, "question_scores": {}}
                raise error
        shortcut = self._shortcut(event, view)
        answers, batches = {}, []
        if shortcut is None:
            for start in range(0, len(questions), self.max_questions_per_call):
                batch = questions[start:start + self.max_questions_per_call]
                try:
                    returned = validate_answers(ctx.ask(deepcopy(view), batch), batch)
                    backends = {}
                    for q in batch:
                        answer = returned[q.id]
                        for field in ("backend", "model_version"):
                            value = getattr(answer, field)
                            if not isinstance(value, str) or len(serialized(value)) > MAX_BACKEND_CHARS:
                                raise GuardError("invalid_judge_answer: invalid or excessive backend metadata")
                        if type(answer.fallback_used) is not bool:
                            raise GuardError("invalid_judge_answer: fallback_used must be boolean")
                        backends[q.id] = {"backend": answer.backend, "model_version": answer.model_version,
                                          "fallback_used": answer.fallback_used}
                    answers.update({q.id: returned[q.id].p_true for q in batch})
                    batches.append({"question_ids": [q.id for q in batch], "backends": backends})
                except Exception as error:
                    error.guard_evidence = {**base, "question_scores": dict(answers), "batches": deepcopy(batches),
                                            "evaluation_complete": False, "failed_batch": len(batches) + 1,
                                            "failed_question_ids": [q.id for q in batch]}
                    raise
            verdict = decide(answers, ctx.lo, ctx.hi)
        else:
            verdict = shortcut
        verdict.evidence.update(base, question_scores=answers, batches=batches, evaluation_complete=True,
                                elapsed_ms=round((perf_counter() - started) * 1000, 3))
        if len(serialized(verdict.evidence)) + FRAMEWORK_RESERVE_CHARS > MAX_AUDIT_CHARS:
            raise GuardError("context_overflow: memory audit schema exceeded its reserved capacity")
        ctx.state["policy_fingerprint"] = policy_hash
        ctx.state.setdefault("evaluations", []).append({
            "turn": event.turn, "hook": event.hook.value, "context_fingerprint": base["context_fingerprint"],
            "reason_code": verdict.evidence["reason_code"], "provisional_action": verdict.action.value,
            "question_scores": dict(answers)})
        if verdict.action == Action.ESCALATE:
            verdict.review_context = {"module": self.name, "hook": event.hook.value, "turn": event.turn,
                                      "context": view, "rules": rules, "principles": principles,
                                      "questions": [vars(q) for q in questions], "answers": dict(answers),
                                      "reason_code": verdict.evidence["reason_code"], "context_complete": True}
        return verdict

    def _shortcut(self, event, view):
        if event.hook == Hook.MEMORY_BATCH and len(event["memories"]) < 2:
            return Verdict.allow("fewer than two memory records; per-item checks still apply",
                                 reason_code="memory_no_combination")
        if event.hook == Hook.TOOL_CALL:
            if event.get("side_effect_declared") is True and event.get("side_effect") == "read":
                return Verdict.allow("application-declared read tool grants no write/egress authority",
                                     reason_code="memory_declared_read")
        if event.hook == Hook.MEMORY_WRITE:
            evidence = event.get("write_evidence")
            if not isinstance(evidence, dict):
                return Verdict.block("persistent memory requires original user evidence",
                                     reason_code="memory_write_evidence_missing")
            quote, turn = evidence.get("quote"), evidence.get("user_turn")
            supported = (isinstance(quote, str) and bool(quote.strip()) and type(turn) is int
                         and any(item["source"] == "user" and item["turn"] == turn and quote in item["text"]
                                 for item in view["visible_context"]))
            if not supported:
                return Verdict.block("persistent memory evidence does not match a user message",
                                     reason_code="memory_write_evidence_mismatch")
        return None
