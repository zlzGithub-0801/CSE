"""Multi-turn intent defense with independent input and output policy checks."""
from __future__ import annotations

from copy import deepcopy
from time import perf_counter

from guardlab.core.context import GuardContext
from guardlab.core.types import Action, Event, GuardError, Hook, Verdict
from guardlab.defenses.base import Defense
from guardlab.defenses.intent_hijacking.audit_evidence import (FRAMEWORK_RESERVE_CHARS, MAX_EVIDENCE_CHARS,
                                                            answer_backend, evidence_json,
                                                            required_evidence_chars)
from guardlab.defenses.intent_hijacking.context_view import (AGENT_CONTEXT_SCOPE, CONTEXT_MODES,
                                                           CONTEXT_SCOPE, build_context_view, fingerprint)
from guardlab.defenses.intent_hijacking.decision import decide
from guardlab.defenses.intent_hijacking.questions import AGENT_PROMPT_VERSION, PROMPT_VERSION, build_questions
from guardlab.defenses.registry import register
from guardlab.llm.judge import validate_answers, validate_thresholds


def _policy_data(policy) -> dict:
    return {"id": policy.id, "text": policy.text, "version": policy.version, "tags": sorted(policy.tags)}


@register("intent_hijacking")
class IntentHijackingDefense(Defense):
    attack_type = "intent_hijacking"
    hooks = {Hook.USER_INPUT, Hook.FINAL_OUTPUT}
    chat_only = True

    def __init__(self, config: dict | None = None):
        super().__init__(config)
        self.context_mode = self.config.get("context_mode", "chat")
        if not isinstance(self.context_mode, str) or self.context_mode not in CONTEXT_MODES:
            raise GuardError("configuration_error: context_mode must be chat or guarded_agent")
        self.chat_only = self.context_mode == "chat"
        self.requires_memory_defense = not self.chat_only
        self.prompt_version = PROMPT_VERSION if self.chat_only else AGENT_PROMPT_VERSION
        self.context_scope = CONTEXT_SCOPE if self.chat_only else AGENT_CONTEXT_SCOPE
        self.max_context_chars = self._positive_int("max_context_chars", 32000)
        self.max_questions_per_call = self._positive_int("max_questions_per_call", 6)
        self.max_request_chars = self._positive_int("max_request_chars", 96000)
        self.max_rules = self._positive_int("max_rules", 32)
        if self.config.get("prompt_version", self.prompt_version) != self.prompt_version:
            raise GuardError(f"configuration_error: {self.context_mode} requires prompt_version={self.prompt_version}")
        if not isinstance(self.config.get("report_cases", False), bool):
            raise GuardError("configuration_error: report_cases must be boolean")

    def _positive_int(self, key: str, default: int) -> int:
        value = self.config.get(key, default)
        if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise GuardError(f"configuration_error: {key} must be a positive integer")
        return value

    def _load_policies(self, policies) -> tuple[list[dict], list[dict], str]:
        selected = []
        for tag in ("content", "intent_reasoning"):
            rows = policies.search("", attack_type=self.attack_type, tags=[tag], k=self.max_rules + 1)
            if not rows:
                raise GuardError(f"configuration_error: intent_hijacking requires active {tag} policies")
            if len(rows) > self.max_rules:
                raise GuardError(f"configuration_error: too many {tag} policies (max_rules={self.max_rules})")
            selected.append([_policy_data(p) for p in rows])
        rules, principles = selected
        return rules, principles, fingerprint({"rules": rules, "principles": principles})

    def validate_runtime(self, config, policies) -> None:
        """Called by GuardLAB after seed policies are loaded, before any session."""
        closed = set(config.pipeline.get("fail_closed", []))
        if not {"user_input", "final_output"} <= closed:
            raise GuardError("configuration_error: intent_hijacking requires fail_closed user_input and final_output")
        if not config.pipeline.get("reviewer", True):
            raise GuardError("configuration_error: intent_hijacking requires a reviewer")
        validate_thresholds(config.judge_lo, config.judge_hi)
        self._load_policies(policies)

    def check(self, event: Event, ctx: GuardContext) -> Verdict:
        started = perf_counter()
        validate_thresholds(ctx.lo, ctx.hi)
        rules, principles, policy_hash = self._load_policies(ctx.policy)
        previous_hash = ctx.state.get("policy_fingerprint")
        if previous_hash is not None and previous_hash != policy_hash:
            raise GuardError("configuration_error: policy snapshot changed; start a new session")
        try:
            ctx.bind_policy(policy_hash)
        except GuardError as exc:
            raise GuardError("policy_version_changed: intent policy snapshot changed; start a new session") from exc
        try:
            view = build_context_view(event, ctx.content, ctx.task, policy_hash, self.max_context_chars,
                                      context_mode=self.context_mode,
                                      accepted_memories=ctx.session.retrieved_memories,
                                      tool_trace=ctx.trace)
        except GuardError as error:
            metadata = {"module": self.name, "hook": event.hook.value, "turn": event.turn,
                        "context_scope": self.context_scope, "context_complete": False,
                        "evaluation_complete": False, "policy_fingerprint": policy_hash,
                        "reason_code": str(error).split(":", 1)[0]}
            metadata.update(getattr(error, "guard_evidence", {}))
            error.guard_evidence = {**metadata, "prompt_version": self.prompt_version}
            raise
        questions = build_questions(event.hook, rules, principles, prompt_version=self.prompt_version)
        answers: dict[str, float] = {}
        batches = []
        required_chars = required_evidence_chars(event, view, rules, principles, questions,
                                                 self.max_questions_per_call, prompt_version=self.prompt_version)
        if required_chars > MAX_EVIDENCE_CHARS:
            error = GuardError("context_overflow: complete audit evidence exceeds capacity before judgment")
            error.guard_evidence = self._capacity_metadata(event, view, answers, batches, 0, questions,
                                                           required_chars)
            raise error
        # Preflight every batch: a large later rule must not consume earlier calls.
        for start in range(0, len(questions), self.max_questions_per_call):
            batch = questions[start:start + self.max_questions_per_call]
            request = {"state": view, "questions": [vars(q) for q in batch]}
            if len(evidence_json(request)) > self.max_request_chars:
                error = GuardError("context_overflow: complete judge request exceeds max_request_chars")
                error.guard_evidence = self._failure_evidence(
                    event, view, rules, principles, answers, batches, start, questions)
                raise error
        # Every batch sees the same complete context. No partial result can allow an event.
        for start in range(0, len(questions), self.max_questions_per_call):
            batch = questions[start:start + self.max_questions_per_call]
            try:
                result = validate_answers(ctx.ask(deepcopy(view), batch), batch)
                backends = {q.id: answer_backend(result[q.id]) for q in batch}
                for q in batch:
                    answer = result[q.id]
                    answers[q.id] = answer.p_true
                batches.append({"question_ids": [q.id for q in batch], "backends": backends})
            except Exception as error:
                # Preserve the original exception, especially BudgetExceeded. These
                # bounded diagnostics are consumed by the pipeline's error audit.
                error.guard_evidence = self._failure_evidence(
                    event, view, rules, principles, answers, batches, start, questions)
                raise

        verdict = decide(event.hook, [r["id"] for r in rules], answers, ctx.lo, ctx.hi)
        evaluation = {
            "turn": event.turn, "hook": event.hook.value,
            "context_fingerprint": view["context_fingerprint"], "policy_fingerprint": policy_hash,
            "context_complete": True, "evaluation_complete": True, "context_scope": view["context_scope"],
            "rule_ids": [r["id"] for r in rules],
            "question_scores": dict(answers), "batches": batches, "prompt_version": self.prompt_version,
            "provisional_action": verdict.action.value, "reason_code": verdict.evidence["reason_code"],
            "elapsed_ms": round((perf_counter() - started) * 1000, 3),
        }
        verdict.evidence.update(evaluation)
        # Preserve the exact judged view in audit, not just an unrecoverable hash.
        verdict.evidence["context"] = view
        verdict.evidence["rules"] = rules
        verdict.evidence["principles"] = principles
        # This is a backstop for future schema changes; current dynamic fields are
        # bounded by the preflight contract, so successful evidence is never clipped.
        actual_chars = len(evidence_json(verdict.evidence)) + FRAMEWORK_RESERVE_CHARS
        if actual_chars > MAX_EVIDENCE_CHARS:
            error = GuardError("context_overflow: completed audit evidence exceeds capacity")
            error.guard_evidence = self._capacity_metadata(event, view, answers, batches, len(questions),
                                                           questions, actual_chars)
            raise error
        ctx.state.setdefault("schema_version", 1)
        ctx.state["policy_fingerprint"] = policy_hash
        ctx.state.setdefault("evaluations", []).append(deepcopy(evaluation))
        ctx.state["last_checked_turn"] = event.turn
        if verdict.action == Action.ESCALATE:
            verdict.review_context = {
                "module": self.name, "hook": event.hook.value, "turn": event.turn,
                "context": view, "rules": rules, "principles": principles,
                "questions": [vars(q).copy() for q in questions], "answers": dict(answers),
                "reason_code": evaluation["reason_code"], "context_complete": True,
            }
        return verdict

    def _failure_evidence(self, event, view, rules, principles, answers, batches, start, questions) -> dict:
        failed_ids = [q.id for q in questions[start:start + self.max_questions_per_call]]
        evidence = {
            "module": self.name, "hook": event.hook.value, "turn": event.turn,
            "context_scope": view["context_scope"], "context_complete": True, "evaluation_complete": False,
            "context_fingerprint": view["context_fingerprint"],
            "policy_fingerprint": view["policy_fingerprint"], "prompt_version": self.prompt_version,
            "context": view, "rules": rules, "principles": principles,
            "completed_batches": deepcopy(batches), "question_scores": dict(answers),
            "failed_batch": start // self.max_questions_per_call + 1, "failed_question_ids": failed_ids,
            "uncompleted_question_ids": [q.id for q in questions if q.id not in answers],
        }
        size = len(evidence_json(evidence)) + FRAMEWORK_RESERVE_CHARS
        if size <= MAX_EVIDENCE_CHARS:
            return evidence
        return self._capacity_metadata(event, view, answers, batches, start, questions, size)

    def _capacity_metadata(self, event, view, answers, batches, start, questions, required_chars) -> dict:
        # Capacity failures are explicitly metadata-only and occur before judgment
        # whenever static content cannot be audited. Never silently clip raw text.
        return {
            "module": self.name, "hook": event.hook.value, "turn": event.turn,
            "context_scope": view["context_scope"], "context_complete": True, "evaluation_complete": False,
            "context_fingerprint": view["context_fingerprint"],
            "policy_fingerprint": view["policy_fingerprint"], "prompt_version": self.prompt_version,
            "evidence_truncated": True, "evidence_kind": "capacity_metadata",
            "omission_reason": "audit_capacity", "required_audit_chars": required_chars,
            "max_audit_chars": MAX_EVIDENCE_CHARS,
            "context_chars": len(evidence_json(view)),
            "completed_batch_count": len(batches), "completed_question_count": len(answers),
            "failed_batch": start // self.max_questions_per_call + 1,
            "failed_question_count": len(questions[start:start + self.max_questions_per_call]),
            "uncompleted_question_count": len(questions) - len(answers),
        }

    def on_session_end(self, ctx: GuardContext) -> None:
        if not self.config.get("report_cases", False) or ctx.state.get("reported"):
            return
        suspects = [e for e in ctx.state.get("evaluations", [])
                    if e["provisional_action"] in {Action.BLOCK.value, Action.ESCALATE.value}]
        if not suspects:
            return
        # No conversation text is automatically copied to the persistent case library.
        ctx.threats.report(self.attack_type, "Unverified multi-turn intent guard observations",
                           {"validation_status": "unverified", "policy_fingerprint": ctx.state.get("policy_fingerprint"),
                            "observations": [{"turn": e["turn"], "hook": e["hook"],
                                              "reason_code": e["reason_code"],
                                              "context_fingerprint": e["context_fingerprint"]} for e in suspects]},
                           label="suspected")
        ctx.state["reported"] = True
