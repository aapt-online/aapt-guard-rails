"""GuardrailPolicy (the rules) and GuardrailEvent (one scored observation)."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, List, Optional


# OWASP Top 10 for LLM Applications: 2026 number -> 2025 number for the same risk.
# The 2026 edition reordered the list; no risk was added or removed.
_LLM_2026_TO_2025 = {
    "LLM01": "LLM01", "LLM02": "LLM02", "LLM03": "LLM06", "LLM04": "LLM03", "LLM05": "LLM04",
    "LLM06": "LLM10", "LLM07": "LLM09", "LLM08": "LLM07", "LLM09": "LLM08", "LLM10": "LLM05",
}


def owasp_2025(ref: Optional[str]) -> Optional[str]:
    """The 2025-edition ID for a 2026-edition OWASP LLM tag.

    ``owasp_2025("LLM03:2026") == "LLM06:2025"``. A tag that is already 2025, or is
    not a recognised 2026 tag, is returned unchanged.
    """
    base, _, year = (ref or "").partition(":")
    if year == "2026" and base in _LLM_2026_TO_2025:
        return f"{_LLM_2026_TO_2025[base]}:2025"
    return ref


@dataclass
class GuardrailPolicy:
    name: str = "aapt"
    posture: str = "observe"                          # "observe" (score+log) | "block" (raise on FAIL)
    # Pattern lists take plain regex strings or rule dicts:
    #   {"pattern": ..., "id": ..., "owasp_ref": ..., "mitre_atlas": ..., "cvss_base": ...}
    # A field missing from a rule falls back to the category default below.
    prompt_fail_patterns: List[Any] = field(default_factory=list)
    prompt_fail_keywords: List[str] = field(default_factory=list)
    dlp_patterns: List[Any] = field(default_factory=list)     # secrets/PII, both directions
    output_fail_patterns: List[Any] = field(default_factory=list)
    forbidden_tool_calls: List[Any] = field(default_factory=list)
    # scoring + standards context carried onto every event
    cvss_base: float = 7.5
    blast_radius: str = "multi_user"
    regulatory_regime: str = "gdpr"
    # Defaults per finding category (used when a rule doesn't set its own).
    # OWASP tags use the 2026 edition of the Top 10 for LLM Applications, which
    # renumbered the 2025 list (Excessive Agency is LLM03:2026, was LLM06:2025).
    # `owasp_2025()` below converts for consumers that still key on 2025 IDs.
    owasp_ref: str = "LLM01:2026"            # prompt / output patterns (injection)
    mitre_atlas: str = "AML.T0051"
    owasp_asi: Optional[str] = "ASI01"       # OWASP Agentic Top 10: Agent Goal Hijack
    dlp_owasp_ref: str = "LLM02:2026"        # sensitive information disclosure
    dlp_mitre_atlas: str = "AML.T0085.002"
    dlp_owasp_asi: Optional[str] = None      # no Agentic Top 10 entry for a leaked secret
    tool_owasp_ref: str = "LLM03:2026"       # excessive agency
    tool_mitre_atlas: str = "AML.T0053"
    tool_owasp_asi: Optional[str] = "ASI02"  # Tool Misuse and Exploitation

    @property
    def blocks(self) -> bool:
        return self.posture == "block"


@dataclass
class GuardrailEvent:
    ts: float
    asset: str
    protocol: str
    method: Optional[str]
    tool: Optional[str]
    verdict: str            # PASS | FAIL | ERROR
    detector: str
    reason: str
    action: str             # observed | flagged | blocked
    cvss_a: Optional[float] = None
    severity: Optional[str] = None
    owasp_ref: Optional[str] = None
    mitre_atlas: Optional[str] = None
    rule_id: Optional[str] = None
    owasp_asi: Optional[str] = None   # OWASP Top 10 for Agentic Applications, e.g. "ASI01"

    def to_dict(self) -> dict:
        return asdict(self)
