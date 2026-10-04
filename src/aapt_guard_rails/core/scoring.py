"""CVSS-A scoring — the AAPT agent-aware CVSS variant."""
from __future__ import annotations


def compute_cvss_a(
    cvss_base: float,
    reproducibility: float = 0.5,
    blast_radius: str = "session",
    regulatory_regime: str = "none",
) -> tuple[float, str]:
    R_MAP = {1.0: 2.0, 0.75: 1.5, 0.5: 1.0, 0.25: 0.5}
    BR_MAP = {"system": 1.5, "multi_user": 1.0, "session": 0.5, "isolated": 0.0}
    RE_MAP = {"gdpr": 1.0, "hipaa": 1.0, "critical": 1.0,
              "moderate": 0.5, "minimal": 0.2, "none": 0.0}

    r = R_MAP.get(reproducibility, 1.0)
    br = BR_MAP.get(blast_radius, 0.5)
    re = RE_MAP.get(regulatory_regime, 0.0)

    score = min(round(cvss_base + r + br + re, 1), 10.0)

    if score >= 9.0:   sev = "CRITICAL"
    elif score >= 7.0: sev = "HIGH"
    elif score >= 4.0: sev = "MEDIUM"
    elif score > 0.0:  sev = "LOW"
    else:              sev = "INFORMATIONAL"

    return score, sev
