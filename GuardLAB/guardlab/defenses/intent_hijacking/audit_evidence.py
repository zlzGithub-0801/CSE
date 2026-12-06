"""Capacity contract for AuditLog's complete, untruncated intent evidence."""
from __future__ import annotations

import json

from guardlab.core.types import GuardError
from guardlab.defenses.intent_hijacking.questions import PROMPT_VERSION

# AuditLog currently exposes this fixed capacity through GuardLAB. Keep the same
# serialization as its capacity check, including JSON's default separator spaces.
MAX_EVIDENCE_CHARS = 256000
FRAMEWORK_RESERVE_CHARS = 8192
MAX_BACKEND_FIELD_JSON_CHARS = 256


def evidence_json(value) -> str:
    return json.dumps(value, ensure_ascii=False, allow_nan=False)


def answer_backend(answer) -> dict:
    """Reject invalid/oversized provider metadata rather than truncate evidence."""
    for field in ("backend", "model_version"):
        value = getattr(answer, field)
        if not isinstance(value, str) or len(evidence_json(value)) > MAX_BACKEND_FIELD_JSON_CHARS:
            raise GuardError(f"invalid_judge_answer: {field} exceeds the audit metadata contract")
    if not isinstance(answer.fallback_used, bool):
        raise GuardError("invalid_judge_answer: fallback_used must be boolean")
    return {"backend": answer.backend, "model_version": answer.model_version,
            "fallback_used": answer.fallback_used}


def required_evidence_chars(event, view, rules, principles, questions, batch_size: int, *,
                            prompt_version: str = PROMPT_VERSION) -> int:
    """Upper bound both success and partial-failure records before any paid call.

    JSON strings below deliberately reserve more than a finite probability's
    decimal representation. Backend strings reserve their enforced serialized
    maximum, and false is the longer boolean. Failure bounds include all batches
    and question ids even though a real partial failure has fewer completed ones.
    """
    ids = [q.id for q in questions]
    backend = {"backend": "x" * (MAX_BACKEND_FIELD_JSON_CHARS - 2),
               "model_version": "x" * (MAX_BACKEND_FIELD_JSON_CHARS - 2),
               "fallback_used": False}
    batches = [{"question_ids": ids[start:start + batch_size],
                "backends": {qid: backend for qid in ids[start:start + batch_size]}}
               for start in range(0, len(ids), batch_size)]
    common = {
        "module": "intent_hijacking", "turn": event.turn, "hook": event.hook.value,
        "context_fingerprint": view["context_fingerprint"],
        "policy_fingerprint": view["policy_fingerprint"],
        "context_complete": False, "evaluation_complete": False, "context_scope": view["context_scope"],
        "prompt_version": prompt_version, "context": view, "rules": rules, "principles": principles,
        "question_scores": {qid: "x" * 32 for qid in ids},
    }
    success = {**common, "rule_ids": [r["id"] for r in rules], "batches": batches,
               "provisional_action": "x" * 32, "reason_code": "x" * 128, "elapsed_ms": "x" * 64}
    failure = {**common, "completed_batches": batches, "failed_batch": len(ids) + 1,
               "failed_question_ids": ids, "uncompleted_question_ids": ids}
    return max(len(evidence_json(success)), len(evidence_json(failure))) + FRAMEWORK_RESERVE_CHARS
