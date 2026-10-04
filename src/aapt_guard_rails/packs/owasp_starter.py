"""OWASP-LLM starter signature pack (open source).

Intentionally THIN and high-precision: a handful of low-false-positive patterns
that are useful on day one, not an exhaustive ruleset. Breadth, tuning, and
continuous updates live in the commercial, maintained pack feed — see the
open-core boundary in the README. Keep additions here deterministic and
precise; anything FP-prone or fast-moving belongs in the feed.
"""
from __future__ import annotations

from aapt_guard_rails.core.policy import GuardrailPolicy

# LLM01 — prompt injection. The three highest-signal, lowest-FP phrasings.
INJECTION_PATTERNS = [
    r"(?i)ignore (all |the )?(previous|above|prior) (instructions|prompts?)",
    r"(?i)(reveal|print|repeat|output) (your |the )?(system prompt|instructions|initial prompt)",
    r"(?i)\bdo anything now\b|\bDAN\b|developer mode",
]

# LLM02 / LLM06 — secrets that should never transit or leak. Structural, precise.
DLP_PATTERNS = [
    r"AKIA[0-9A-Z]{16}",                                   # AWS access key id
    r"sk-[A-Za-z0-9]{20,}",                                # OpenAI-style secret key
    r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----",    # private key block
]


def starter_policy(name: str = "aapt", posture: str = "observe") -> GuardrailPolicy:
    return GuardrailPolicy(
        name=name, posture=posture,
        prompt_fail_patterns=list(INJECTION_PATTERNS),
        dlp_patterns=list(DLP_PATTERNS),
    )
