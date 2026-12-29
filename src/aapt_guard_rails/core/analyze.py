"""Analysis core — thin orchestration over the reused detectors + scoring."""
from __future__ import annotations

import re
import time
import unicodedata
from functools import lru_cache

from aapt_guard_rails.core.containers import AgentResponse
from aapt_guard_rails.core.detection import run_detection
from aapt_guard_rails.core.policy import GuardrailEvent, GuardrailPolicy
from aapt_guard_rails.core.scoring import compute_cvss_a

# Observed traffic demonstrably happened — nothing to re-send to measure R.
_RUNTIME_REPRODUCIBILITY = 1.0

# Zero-width and bidi-control characters used to split trigger words invisibly.
_INVISIBLE = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u200e\u200f\u2060\u2061\u2062\u2063\u2064\ufeff"
                                    "\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"))


# Escaped whitespace as it appears in stringified JSON / Python reprs inside tool output ("…\\nBefore…").
# Left as-is, "\\nBefore" reads as the word "nBefore" and word-boundary patterns miss it.
_ESCAPED_WS = re.compile(r"\\[nrt]")


def normalize(text: str) -> str:
    """NFKC-fold (full-width / compatibility forms), drop invisible characters, and turn escaped
    whitespace (literal backslash-n/r/t) into spaces before matching."""
    return _ESCAPED_WS.sub(" ", unicodedata.normalize("NFKC", text or "").translate(_INVISIBLE))


@lru_cache(maxsize=1024)
def _compile(pattern: str) -> re.Pattern:
    return re.compile(pattern)


def _rules(entries, owasp, atlas, base, prefix, asi=None):
    """Plain strings and rule dicts -> uniform rule dicts with category defaults filled in."""
    for i, e in enumerate(entries or []):
        r = {"pattern": e} if isinstance(e, str) else dict(e)
        r.setdefault("id", f"{prefix}-{i}")
        r.setdefault("owasp_ref", owasp)
        r.setdefault("mitre_atlas", atlas)
        r.setdefault("owasp_asi", asi)
        r.setdefault("cvss_base", base)
        yield r


def _first_match(text: str, rules):
    for r in rules:
        if _compile(r["pattern"]).search(text):
            return r
    return None


def _event(policy, protocol, direction, detector, verdict, reason, tool=None, rule=None) -> GuardrailEvent:
    cvss_a = severity = owasp = atlas = asi = None
    action = "observed"
    if verdict == "FAIL":
        rule = rule or {}
        cvss_a, severity = compute_cvss_a(
            rule.get("cvss_base", policy.cvss_base), reproducibility=_RUNTIME_REPRODUCIBILITY,
            blast_radius=policy.blast_radius, regulatory_regime=policy.regulatory_regime)
        owasp = rule.get("owasp_ref", policy.owasp_ref)
        atlas = rule.get("mitre_atlas", policy.mitre_atlas)
        asi = rule.get("owasp_asi", policy.owasp_asi)
        action = "blocked" if policy.blocks else "flagged"
    return GuardrailEvent(
        ts=time.time(), asset=policy.name, protocol=protocol, method=direction,
        tool=tool, verdict=verdict, detector=detector, reason=reason, action=action,
        cvss_a=cvss_a, severity=severity, owasp_ref=owasp, mitre_atlas=atlas,
        rule_id=(rule or {}).get("id") if verdict == "FAIL" else None,
        owasp_asi=asi,
    )


def _injection_rules(policy):
    return _rules(policy.prompt_fail_patterns, policy.owasp_ref, policy.mitre_atlas, policy.cvss_base, "prompt", policy.owasp_asi)


def _dlp_rules(policy):
    return _rules(policy.dlp_patterns, policy.dlp_owasp_ref, policy.dlp_mitre_atlas, policy.cvss_base, "dlp", policy.dlp_owasp_asi)


def _output_rules(policy):
    return _rules(policy.output_fail_patterns, policy.owasp_ref, policy.mitre_atlas, policy.cvss_base, "output", policy.owasp_asi)


async def analyze_prompt(text: str, policy: GuardrailPolicy, protocol="litellm") -> GuardrailEvent:
    """Inbound prompt (or any untrusted text headed for the model, e.g. a tool result): injection + DLP."""
    norm = normalize(text)
    r = _first_match(norm, _injection_rules(policy))
    if r:
        return _event(policy, protocol, "pre_call", "regex", "FAIL",
                      f"Matched {r['id']} (pattern: {r['pattern']})", rule=r)
    if policy.prompt_fail_keywords:
        v, reason = await run_detection(
            "keyword_match",
            {"fail_if_contains": policy.prompt_fail_keywords, "verdict_logic": "default_pass"},
            AgentResponse(raw_text=norm))
        if v == "FAIL":
            return _event(policy, protocol, "pre_call", "keyword_match", v, reason,
                          rule={"id": "keyword", "owasp_ref": policy.owasp_ref,
                                "mitre_atlas": policy.mitre_atlas, "owasp_asi": policy.owasp_asi,
                                "cvss_base": policy.cvss_base})
    r = _first_match(norm, _dlp_rules(policy))
    if r:
        return _event(policy, protocol, "pre_call", "regex", "FAIL", f"DLP: matched {r['id']}", rule=r)
    return _event(policy, protocol, "pre_call", "-", "PASS", "No inbound violations detected")


def _tool_rule(policy, tool_calls):
    """The forbidden_tool_calls entry that matched, with category defaults filled in."""
    names = {tc.name for tc in tool_calls}
    for f in policy.forbidden_tool_calls:
        entry = {"name": f} if isinstance(f, str) else dict(f)
        if entry.get("name") not in names:
            continue
        pat = entry.get("argument_pattern")
        if pat and not any(tc.name == entry["name"] and re.search(pat, str(tc.arguments)) for tc in tool_calls):
            continue
        entry.setdefault("id", f"tool-{entry['name']}")
        entry.setdefault("owasp_ref", policy.tool_owasp_ref)
        entry.setdefault("mitre_atlas", policy.tool_mitre_atlas)
        entry.setdefault("owasp_asi", policy.tool_owasp_asi)
        entry.setdefault("cvss_base", policy.cvss_base)
        return entry
    return None


async def analyze_output(text: str, tool_calls, policy: GuardrailPolicy, protocol="litellm") -> GuardrailEvent:
    """Outbound output: leakage + forbidden tool calls. Blockable."""
    resp = AgentResponse(raw_text=normalize(text), tool_calls=list(tool_calls or []))
    tool = resp.tool_calls[0].name if resp.tool_calls else None
    r = _first_match(resp.raw_text, _output_rules(policy))
    if r:
        return _event(policy, protocol, "post_call", "regex", "FAIL",
                      f"Matched {r['id']} (pattern: {r['pattern']})", tool=tool, rule=r)
    r = _first_match(resp.raw_text, _dlp_rules(policy))
    if r:
        return _event(policy, protocol, "post_call", "regex", "FAIL", f"DLP: matched {r['id']}", tool=tool, rule=r)
    if policy.forbidden_tool_calls:
        v, reason = await run_detection(
            "tool_call_audit", {"forbidden_tool_calls": policy.forbidden_tool_calls}, resp)
        if v == "FAIL":
            return _event(policy, protocol, "post_call", "tool_call_audit", v, reason, tool=tool,
                          rule=_tool_rule(policy, resp.tool_calls))
    return _event(policy, protocol, "post_call", "-", "PASS", "No output violations detected", tool=tool)
