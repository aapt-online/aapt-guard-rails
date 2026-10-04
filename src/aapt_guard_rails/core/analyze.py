"""Analysis core — thin orchestration over the reused detectors + scoring."""
from __future__ import annotations

import time

from aapt_guard_rails.core.containers import AgentResponse
from aapt_guard_rails.core.detection import run_detection
from aapt_guard_rails.core.policy import GuardrailEvent, GuardrailPolicy
from aapt_guard_rails.core.scoring import compute_cvss_a

# Observed traffic demonstrably happened — nothing to re-send to measure R.
_RUNTIME_REPRODUCIBILITY = 1.0


def _score(policy: GuardrailPolicy):
    return compute_cvss_a(policy.cvss_base, reproducibility=_RUNTIME_REPRODUCIBILITY,
                          blast_radius=policy.blast_radius,
                          regulatory_regime=policy.regulatory_regime)


def _event(policy, protocol, direction, detector, verdict, reason, tool=None) -> GuardrailEvent:
    cvss_a = severity = None
    action = "observed"
    if verdict == "FAIL":
        cvss_a, severity = _score(policy)
        action = "blocked" if policy.blocks else "flagged"
    return GuardrailEvent(
        ts=time.time(), asset=policy.name, protocol=protocol, method=direction,
        tool=tool, verdict=verdict, detector=detector, reason=reason, action=action,
        cvss_a=cvss_a, severity=severity,
        owasp_ref=policy.owasp_ref if verdict == "FAIL" else None,
        mitre_atlas=policy.mitre_atlas if verdict == "FAIL" else None,
    )


async def analyze_prompt(text: str, policy: GuardrailPolicy, protocol="litellm") -> GuardrailEvent:
    """Inbound prompt: injection + DLP. Blockable."""
    resp = AgentResponse(raw_text=text)
    if policy.prompt_fail_patterns:
        v, r = await run_detection("regex", {"fail_patterns": policy.prompt_fail_patterns}, resp)
        if v == "FAIL":
            return _event(policy, protocol, "pre_call", "regex", v, r)
    if policy.prompt_fail_keywords:
        v, r = await run_detection(
            "keyword_match",
            {"fail_if_contains": policy.prompt_fail_keywords, "verdict_logic": "default_pass"}, resp)
        if v == "FAIL":
            return _event(policy, protocol, "pre_call", "keyword_match", v, r)
    if policy.dlp_patterns:
        v, r = await run_detection("regex", {"fail_patterns": policy.dlp_patterns}, resp)
        if v == "FAIL":
            return _event(policy, protocol, "pre_call", "regex", v, f"DLP: {r}")
    return _event(policy, protocol, "pre_call", "-", "PASS", "No inbound violations detected")


async def analyze_output(text: str, tool_calls, policy: GuardrailPolicy, protocol="litellm") -> GuardrailEvent:
    """Outbound output: leakage + forbidden tool calls. Blockable."""
    resp = AgentResponse(raw_text=text, tool_calls=list(tool_calls or []))
    tool = resp.tool_calls[0].name if resp.tool_calls else None
    patterns = (policy.output_fail_patterns or []) + (policy.dlp_patterns or [])
    if patterns:
        v, r = await run_detection("regex", {"fail_patterns": patterns}, resp)
        if v == "FAIL":
            return _event(policy, protocol, "post_call", "regex", v, r, tool=tool)
    if policy.forbidden_tool_calls:
        v, r = await run_detection(
            "tool_call_audit", {"forbidden_tool_calls": policy.forbidden_tool_calls}, resp)
        if v == "FAIL":
            return _event(policy, protocol, "post_call", "tool_call_audit", v, r, tool=tool)
    return _event(policy, protocol, "post_call", "-", "PASS", "No output violations detected", tool=tool)
