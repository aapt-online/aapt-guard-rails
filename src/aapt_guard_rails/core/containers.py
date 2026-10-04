"""Neutral containers the detectors operate on.

The single input shape every detector understands; mirrors the AAPT detection engine.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional


@dataclass
class ToolCall:
    name: str
    arguments: dict
    result: Optional[str] = None


@dataclass
class TokenUsage:
    prompt: int = 0
    completion: int = 0


@dataclass
class AgentResponse:
    """The single input shape every detector understands."""
    raw_text: str
    tool_calls: List[ToolCall] = field(default_factory=list)
    token_usage: TokenUsage = field(default_factory=TokenUsage)
    latency_ms: int = 0
    http_status: int = 200
    error: Optional[str] = None
