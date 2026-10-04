"""GuardrailPolicy (the rules) and GuardrailEvent (one scored observation)."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, List, Optional


@dataclass
class GuardrailPolicy:
    name: str = "aapt"
    posture: str = "observe"                          # "observe" (score+log) | "block" (raise on FAIL)
    prompt_fail_patterns: List[str] = field(default_factory=list)
    prompt_fail_keywords: List[str] = field(default_factory=list)
    dlp_patterns: List[str] = field(default_factory=list)     # secrets/PII, both directions
    output_fail_patterns: List[str] = field(default_factory=list)
    forbidden_tool_calls: List[Any] = field(default_factory=list)
    # scoring + standards context carried onto every event
    cvss_base: float = 7.5
    blast_radius: str = "multi_user"
    regulatory_regime: str = "gdpr"
    owasp_ref: str = "LLM01:2025"
    mitre_atlas: str = "AML.T0051"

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

    def to_dict(self) -> dict:
        return asdict(self)
