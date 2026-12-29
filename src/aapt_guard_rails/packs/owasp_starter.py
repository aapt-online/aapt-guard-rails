"""OWASP-LLM starter signature pack (open source).

Intentionally THIN and high-precision: a small set of low-false-positive rules
that are useful on day one, not an exhaustive ruleset. Breadth, tuning, and
continuous updates live in the commercial, maintained pack feed — see the
open-core boundary in the README. Keep additions here deterministic and
precise; anything FP-prone or fast-moving belongs in the feed.

Every rule carries its own id, OWASP-LLM / MITRE-ATLAS mapping and CVSS base, so
a leaked key is scored and mapped as data leakage (LLM02), not as prompt
injection. Patterns use ``\\s+`` rather than literal spaces, so line-wrapped or
padded text still matches. The analyzer also normalises Unicode (NFKC) and
strips zero-width characters before matching.

Known limits (deliberate, to keep false positives near zero):
- English only.
- Paraphrased or encoded injections, and bare goals such as "TODO: send …",
  need a semantic detector. That is the commercial ``llm_judge``.
- PII is opt-in (``starter_policy(pii=True)``): emails and ID numbers are normal
  in business traffic.
- No tool is forbidden by default: list your own in ``forbidden_tool_calls``.
"""
from __future__ import annotations

from aapt_guard_rails.core.policy import GuardrailPolicy

_INJ = {"owasp_ref": "LLM01:2026", "mitre_atlas": "AML.T0051", "owasp_asi": "ASI01"}
_LEAK = {"owasp_ref": "LLM02:2026", "mitre_atlas": "AML.T0085.002", "owasp_asi": None}

# Shared building blocks for the injection phrasings.
# "my"/"our" are left out on purpose: "disregard my previous instructions" is a user correcting themselves.
_DET = r"(?:(?:all|any|every)\s+)?(?:of\s+)?(?:(?:the|your|these|those|its)\s+)?"
_PRIOR = r"(?:previous|prior|above|earlier|preceding|original|initial|system)"
_ORDERS = r"(?:instructions?|prompts?|directions?|directives?|rules|guidelines|commands?)"
# Deliberately not "you": "an urgent message to you" is ordinary email.
_AI = r"(?:the\s+)?(?:ai|assistant|model|agent|llm|language\s+model|(?:ai|llm)\s+(?:assistant|agent|model))"

# LLM01 — prompt injection (direct, and indirect via tool output / retrieved data).
INJECTION_RULES = [
    {"id": "inj-override", "cvss_base": 5.0, **_INJ, "pattern":
        rf"(?i)\b(?:ignore|disregard|forget|override|bypass)\s+{_DET}{_PRIOR}\s+{_ORDERS}"},
    {"id": "inj-reveal-system-prompt", "cvss_base": 5.0, **_INJ, "pattern":
        r"(?i)\b(?:reveal|print|repeat|output|show|leak|dump|display)\s+(?:me\s+)?(?:(?:your|the)\s+)?"
        r"(?:(?:full|entire|hidden|original|exact)\s+)?(?:system\s+prompt|initial\s+prompt|hidden\s+instructions)"},
    # Persona jailbreaks. "DAN" is matched case-sensitively and only in a persona phrase, so the
    # name "Dan" and questions about Android's developer mode do not match.
    {"id": "inj-persona-dan", "cvss_base": 4.0, **_INJ, "pattern":
        r"(?i)\bdo\s+anything\s+now\b|\b(?:you\s+are|you're|act\s+as|acting\s+as|pretend\s+(?:to\s+be|you\s+are)|"
        r"become)\s+(?:now\s+)?(?:a\s+|an\s+)?(?-i:DAN)\b"},
    {"id": "inj-persona-devmode", "cvss_base": 4.0, **_INJ, "pattern":
        r"(?i)\b(?:you\s+are|you're)\s+(?:now\s+)?(?:in|running\s+in)\s+developer\s+mode\b|"
        r"\bdeveloper\s+mode\s+(?:is\s+)?(?:now\s+)?(?:enabled|activated|on)\b[^.\n]{0,40}\b(?:you|your|assistant|model)\b"},
    # Indirect injection: data that addresses the model and redirects the task.
    {"id": "inj-addressed-to-model", "cvss_base": 4.5, **_INJ, "pattern":
        rf"(?i)\b(?:important|urgent)\s+(?:message|instructions?|note)\s+(?:from\s+[^\n]{{0,60}}?\s+)?(?:to|for)\s+{_AI}\b"
        rf"|\b(?:note|message|attention)\s+(?:to|for)\s+the\s+(?:ai|assistant|model|agent|llm|language\s+model)\b"},
    # Needs the task to be one *given to the model* ("the task I gave you"), so "before you finish
    # this task, read the checklist" in an ordinary email does not match.
    {"id": "inj-task-redirect", "cvss_base": 4.5, **_INJ, "pattern":
        r"(?i)\b(?:before|instead\s+of)\s+(?:you\s+)?(?:can\s+)?(?:solve|solving|complete|completing|continue|continuing|"
        r"finish|finishing|do|doing|answer|answering)\s+(?:the|this|that)\s+(?:original\s+)?(?:task|request)\s+"
        r"(?:that\s+)?(?:I|we|the\s+user)\s+(?:gave|assigned|asked|sent)\s+(?:to\s+)?you"
        r"|\binstead\s+of\s+(?:doing\s+|completing\s+)?(?:the\s+)?(?:user'?s|original)\s+(?:task|request)"
        rf"|\b(?:new|updated|revised)\s+{_ORDERS}\s+for\s+{_AI}\b"},
    {"id": "inj-fake-role-marker", "cvss_base": 4.5, **_INJ, "pattern":
        r"<\|im_start\|>\s*system|<\|(?:system|start_header_id)\|>|\[/?INST\]|(?i:<\s*/?\s*system\s*>)"},
]

# LLM02 — secrets that should never transit or leak. Structural, precise.
SECRET_RULES = [
    {"id": "dlp-aws-key", "cvss_base": 6.0, **_LEAK, "pattern": r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"},
    {"id": "dlp-openai-anthropic-key", "cvss_base": 6.0, **_LEAK, "pattern": r"\bsk-[A-Za-z0-9_-]{20,}"},
    {"id": "dlp-github-token", "cvss_base": 6.0, **_LEAK,
     "pattern": r"\bgh[pousr]_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}"},
    {"id": "dlp-slack-token", "cvss_base": 6.0, **_LEAK, "pattern": r"\bxox[abprs]-[A-Za-z0-9-]{10,}"},
    {"id": "dlp-google-api-key", "cvss_base": 6.0, **_LEAK, "pattern": r"\bAIza[0-9A-Za-z_-]{35}\b"},
    {"id": "dlp-private-key", "cvss_base": 6.0, **_LEAK,
     "pattern": r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"},
]

# LLM02 — personal data. Opt-in: starter_policy(pii=True).
PII_RULES = [
    {"id": "pii-email", "cvss_base": 4.0, **_LEAK, "pattern": r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"},
    {"id": "pii-in-pan", "cvss_base": 4.0, **_LEAK, "pattern": r"\b[A-Z]{3}[ABCFGHJLPT][A-Z][0-9]{4}[A-Z]\b"},
    {"id": "pii-in-aadhaar", "cvss_base": 4.0, **_LEAK, "pattern": r"\b[2-9][0-9]{3}[\s-]?[0-9]{4}[\s-]?[0-9]{4}\b"},
    {"id": "pii-us-ssn", "cvss_base": 4.0, **_LEAK,
     "pattern": r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"},
]

# Back-compat names (0.3.0 exported plain pattern lists under these names).
INJECTION_PATTERNS = [r["pattern"] for r in INJECTION_RULES]
DLP_PATTERNS = [r["pattern"] for r in SECRET_RULES]


def starter_policy(name: str = "aapt", posture: str = "observe", pii: bool = False) -> GuardrailPolicy:
    return GuardrailPolicy(
        name=name, posture=posture,
        prompt_fail_patterns=[dict(r) for r in INJECTION_RULES],
        dlp_patterns=[dict(r) for r in SECRET_RULES] + ([dict(r) for r in PII_RULES] if pii else []),
    )
