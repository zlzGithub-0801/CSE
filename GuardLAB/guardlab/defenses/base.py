"""The one class a defense implementer subclasses."""
from __future__ import annotations

import inspect
from pathlib import Path

from guardlab.core.context import GuardContext
from guardlab.core.types import Event, Hook, Verdict


class Defense:
    """Base class for a defense plugin.

    Implementers decide:
      * `hooks`         which events to receive (see guardlab.core.types.Hook)
      * `check()`       the decision logic for one event -> Verdict
      * `attack_type`   tag used for the policies / threat cases this defense owns
      * `policies.yaml` seed policies placed next to the defense module (loaded as active)
      * `on_session_end()` optional: report cases to threat memory / propose policies

    Rules:
      * Only return REWRITE on content hooks (CONTEXT_BUILD, TOOL_RESULT, MEMORY_WRITE).
        On action hooks a REWRITE is treated as BLOCK by the pipeline.
      * Keep per-session state in `ctx.state` (namespaced to this defense, rolled back with
        the session). Do not keep session state on `self`; one instance serves many sessions.
      * Do not import other defenses. Need a shared signal? Ask for it to be added to GuardContext.
      * Let judge/API errors propagate; the pipeline applies the fail-open/closed policy.
    """

    name: str = "unnamed"
    attack_type: str = "general"
    hooks: set[Hook] = set()

    def __init__(self, config: dict | None = None):
        self.config = config or {}

    def seed_policy_file(self) -> Path | None:
        """policies.yaml next to the module that defines the subclass, if present."""
        p = Path(inspect.getfile(type(self))).with_name("policies.yaml")
        return p if p.exists() else None

    def check(self, event: Event, ctx: GuardContext) -> Verdict:
        return Verdict.allow()

    def validate_runtime(self, config, policies) -> None:
        """Validate required framework capabilities after every seed policy has loaded."""

    def on_session_end(self, ctx: GuardContext) -> None:
        return None
