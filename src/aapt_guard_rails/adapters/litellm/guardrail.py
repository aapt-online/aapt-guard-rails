"""AAPTGuardrail — a LiteLLM CustomGuardrail backed by the aapt-guard-rails engine.

Verified against litellm 1.100.1. Register in config.yaml:

    guardrails:
      - guardrail_name: "aapt"
        litellm_params:
          guardrail: aapt_guard_rails.adapters.litellm.guardrail.AAPTGuardrail
          mode: [pre_call, post_call]
          default_on: true

Posture is read from env AAPT_GUARDRAIL_POSTURE (observe|block). Blocking is by
raising: on FAIL in block posture we raise AAPTGuardrailViolation, which
subclasses FastAPI HTTPException so the proxy returns a clean HTTP 400.
"""
from __future__ import annotations

import json
import logging
import os
from typing import Any, Callable, Optional

from aapt_guard_rails.core.analyze import analyze_output, analyze_prompt
from aapt_guard_rails.core.policy import GuardrailEvent, GuardrailPolicy
from aapt_guard_rails.adapters.litellm.normalize import output_text_and_tools, prompt_text
from aapt_guard_rails.packs import starter_policy

logger = logging.getLogger("aapt.guardrail")

try:
    from litellm.integrations.custom_guardrail import CustomGuardrail as _Base
    _HAS_LITELLM = True
except Exception:  # pragma: no cover
    class _Base:
        def __init__(self, *a, **k):
            pass
    _HAS_LITELLM = False

try:
    from fastapi import HTTPException as _ViolationBase
    _HAS_FASTAPI = True
except Exception:  # pragma: no cover
    _ViolationBase = Exception
    _HAS_FASTAPI = False


class AAPTGuardrailViolation(_ViolationBase):
    """Raised to block a call; a policy block is a client error (HTTP 400)."""

    def __init__(self, event: GuardrailEvent):
        self.event = event
        msg = f"AAPT guardrail blocked ({event.detector}): {event.reason}"
        if _HAS_FASTAPI:
            super().__init__(status_code=400, detail=msg)
        else:
            super().__init__(msg)


Emitter = Callable[[GuardrailEvent], None]


class AAPTGuardrail(_Base):
    def __init__(self, policy: Optional[GuardrailPolicy] = None,
                 emit: Optional[Emitter] = None, guardrail_name: str = "aapt", **kwargs):
        if policy is None:
            posture = os.getenv("AAPT_GUARDRAIL_POSTURE", "observe").strip().lower()
            policy = starter_policy(guardrail_name, "block" if posture == "block" else "observe")
        self.policy = policy
        self._emit = emit or self._log_event
        self.events: list[GuardrailEvent] = []
        if _HAS_LITELLM:
            super().__init__(guardrail_name=guardrail_name, **kwargs)
        else:  # pragma: no cover
            super().__init__()

    def _log_event(self, ev: GuardrailEvent) -> None:
        logger.info("aapt.guardrail %s", json.dumps(ev.to_dict(), default=str))

    def _record(self, ev: GuardrailEvent) -> None:
        self.events.append(ev)
        try:
            self._emit(ev)
        except Exception:
            logger.exception("aapt.guardrail emit failed")

    def _enforce(self, ev: GuardrailEvent) -> None:
        self._record(ev)
        if ev.verdict == "FAIL" and self.policy.blocks:
            raise AAPTGuardrailViolation(ev)

    async def async_pre_call_hook(self, user_api_key_dict, cache, data: dict, call_type):
        try:
            ev = await analyze_prompt(prompt_text(data), self.policy)
        except AAPTGuardrailViolation:
            raise
        except Exception:
            logger.exception("aapt.guardrail pre_call failed — failing open")
            return data
        self._enforce(ev)
        return data

    async def async_post_call_success_hook(self, data: dict, user_api_key_dict, response) -> Any:
        try:
            text, tools = output_text_and_tools(response)
            ev = await analyze_output(text, tools, self.policy)
        except AAPTGuardrailViolation:
            raise
        except Exception:
            logger.exception("aapt.guardrail post_call failed — failing open")
            return response
        self._enforce(ev)
        return response

    async def async_moderation_hook(self, data: dict, user_api_key_dict, call_type):
        try:
            ev = await analyze_prompt(prompt_text(data), self.policy)
            self._record(ev)
            if ev.verdict == "FAIL" and self.policy.blocks:
                raise AAPTGuardrailViolation(ev)
        except AAPTGuardrailViolation:
            raise
        except Exception:
            logger.exception("aapt.guardrail moderation failed — failing open")
