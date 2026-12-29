"""Webhook guardrail server — Portkey "Bring Your Own Guardrails", and any
gateway that calls an external HTTP guardrail.

Portkey POSTs a payload with an `eventType` of `beforeRequestHook` (inspect the
inbound request) or `afterRequestHook` (inspect the LLM response), and expects
`{"verdict": <bool>}` back — `true` = no violation, `false` = violation. We also
return a `data` object with the finding (detector, reason, CVSS-A, OWASP/MITRE)
for the gateway's logs. We do not transform payloads (no `transformedData`);
redaction is future work.

Because the gateway sends OpenAI-shaped bodies, we reuse the OpenAI normalizers
and the gateway-agnostic core — no new detection logic.

Install:  pip install "aapt-guard-rails[webhook]"
Run:      python -m aapt_guard_rails.adapters.webhook
"""
from __future__ import annotations

import os
from typing import Callable, Optional

from fastapi import FastAPI, Request

from aapt_guard_rails.adapters.litellm.normalize import output_text_and_tools, prompt_text
from aapt_guard_rails.core.analyze import analyze_output, analyze_prompt
from aapt_guard_rails.core.policy import GuardrailEvent, GuardrailPolicy
from aapt_guard_rails.packs import starter_policy

Emitter = Callable[[GuardrailEvent], None]


def create_app(policy: Optional[GuardrailPolicy] = None,
               emit: Optional[Emitter] = None) -> FastAPI:
    if policy is None:
        posture = os.getenv("AAPT_GUARDRAIL_POSTURE", "observe").strip().lower()
        policy = starter_policy("aapt", "block" if posture == "block" else "observe")

    app = FastAPI(title="aapt-guard-rails webhook", version="0.1.0")

    @app.get("/health")
    async def health():
        return {"status": "ok", "posture": policy.posture}

    @app.post("/")
    async def guardrail(request: Request):
        body = await request.json()
        event_type = body.get("eventType", "beforeRequestHook")

        if event_type == "afterRequestHook":
            resp_json = (body.get("response") or {}).get("json") or {}
            text, tools = output_text_and_tools(resp_json)
            if not text and not tools:
                text = (body.get("response") or {}).get("text", "")
            ev = await analyze_output(text, tools, policy, protocol="portkey")
        else:  # beforeRequestHook
            req_json = (body.get("request") or {}).get("json") or {}
            text = prompt_text(req_json) or (body.get("request") or {}).get("text", "")
            ev = await analyze_prompt(text, policy, protocol="portkey")

        if emit:
            try:
                emit(ev)
            except Exception:
                pass

        # verdict: true = allow (no violation). fail-open semantics live in the
        # gateway (its failOnError / timeout default-true).
        return {
            "verdict": ev.verdict != "FAIL",
            "data": {
                "verdict": ev.verdict,
                "detector": ev.detector,
                "reason": ev.reason,
                "cvss_a": ev.cvss_a,
                "severity": ev.severity,
                "owasp_ref": ev.owasp_ref,
                "mitre_atlas": ev.mitre_atlas,
                "rule_id": ev.rule_id,
                "owasp_asi": ev.owasp_asi,
            },
        }

    return app
