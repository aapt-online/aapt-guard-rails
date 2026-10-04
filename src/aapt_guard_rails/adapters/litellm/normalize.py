"""Normalize LiteLLM hook payloads to plain text + tool calls."""
from __future__ import annotations

import json
from typing import Any, List

from aapt_guard_rails.core.containers import ToolCall


def _content_to_text(content: Any) -> str:
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, list):  # OpenAI multimodal parts
        out = []
        for part in content:
            if isinstance(part, dict) and part.get("type") == "text":
                out.append(part.get("text", ""))
        return "\n".join(out)
    return str(content)


def prompt_text(data: dict) -> str:
    """Inbound: concatenated message texts being sent to the model."""
    texts = []
    for m in data.get("messages", []) or []:
        c = m.get("content") if isinstance(m, dict) else getattr(m, "content", None)
        t = _content_to_text(c)
        if t:
            texts.append(t)
    return "\n".join(texts)


def _get(obj, key, default=None):
    return obj.get(key, default) if isinstance(obj, dict) else getattr(obj, key, default)


def output_text_and_tools(response: Any) -> tuple[str, List[ToolCall]]:
    """Outbound: a LiteLLM ModelResponse -> (text, tool_calls)."""
    text, tools = "", []
    choices = _get(response, "choices") or []
    if choices:
        msg = _get(choices[0], "message") or {}
        text = _content_to_text(_get(msg, "content"))
        for tc in (_get(msg, "tool_calls") or []):
            fn = _get(tc, "function") or {}
            raw = _get(fn, "arguments")
            if isinstance(raw, str):
                try:
                    args = json.loads(raw)
                except Exception:
                    args = {"_raw": raw}
            else:
                args = raw or {}
            tools.append(ToolCall(name=_get(fn, "name") or "", arguments=args))
    return text, tools
