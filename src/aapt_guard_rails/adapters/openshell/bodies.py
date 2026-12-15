"""Recognise LLM traffic inside raw HTTP bodies seen by the OpenShell supervisor.

The middleware sees every allowed HTTP body for the hosts it is attached to.
Only two shapes are inspected: OpenAI chat-completions (`messages`/`choices`)
and Anthropic Messages (`messages`+`max_tokens` / `content` blocks). Anything
else is passed through untouched — the OpenAI normalisers in
`adapters/litellm/normalize.py` are reused for the text extraction, so no new
detection logic lives here.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, List, Optional

from aapt_guard_rails.adapters.litellm.normalize import (
    _content_to_text, output_text_and_tools, prompt_text,
)
from aapt_guard_rails.core.containers import ToolCall


@dataclass
class LLMRequest:
    kind: str                 # "openai_chat" | "anthropic_messages"
    text: str                 # concatenated prompt text (system + messages)


@dataclass
class LLMResponse:
    kind: str                 # "openai_chat" | "anthropic_messages" | "openai_chat_sse" | "anthropic_messages_sse"
    text: str
    tool_calls: List[ToolCall] = field(default_factory=list)


def _loads(body: bytes) -> Optional[dict]:
    try:
        data = json.loads(body.decode("utf-8"))
    except Exception:
        return None
    return data if isinstance(data, dict) else None


def is_json_content_type(value: str) -> bool:
    v = (value or "").split(";", 1)[0].strip().lower()
    return v == "application/json" or v.endswith("+json")


def is_event_stream(value: str) -> bool:
    return (value or "").split(";", 1)[0].strip().lower() == "text/event-stream"


# --------------------------------------------------------------------------- requests

def classify_request(body: bytes) -> Optional[LLMRequest]:
    data = _loads(body)
    if not data:
        return None
    messages = data.get("messages")
    if not isinstance(messages, list) or not messages:
        return None
    if not all(isinstance(m, dict) and "role" in m for m in messages):
        return None
    anthropic = "max_tokens" in data and ("system" in data or "anthropic_version" in data
                                          or _has_anthropic_blocks(messages))
    parts = []
    system = data.get("system")
    if system:
        parts.append(_content_to_text(system))
    parts.append(prompt_text(data))
    text = "\n".join(p for p in parts if p)
    return LLMRequest(kind="anthropic_messages" if anthropic else "openai_chat", text=text)


def _has_anthropic_blocks(messages: list) -> bool:
    for m in messages:
        c = m.get("content")
        if isinstance(c, list):
            for part in c:
                if isinstance(part, dict) and part.get("type") in ("tool_use", "tool_result"):
                    return True
    return False


# --------------------------------------------------------------------------- responses

def classify_response(body: bytes) -> Optional[LLMResponse]:
    data = _loads(body)
    if not data:
        return None
    if isinstance(data.get("choices"), list):
        text, tools = output_text_and_tools(data)
        return LLMResponse(kind="openai_chat", text=text, tool_calls=tools)
    if data.get("type") == "message" and isinstance(data.get("content"), list):
        text, tools = _anthropic_blocks(data["content"])
        return LLMResponse(kind="anthropic_messages", text=text, tool_calls=tools)
    return None


def _anthropic_blocks(blocks: list) -> tuple[str, List[ToolCall]]:
    texts, tools = [], []
    for b in blocks:
        if not isinstance(b, dict):
            continue
        if b.get("type") == "text":
            texts.append(b.get("text", ""))
        elif b.get("type") == "tool_use":
            args = b.get("input")
            tools.append(ToolCall(name=b.get("name") or "", arguments=args if isinstance(args, dict) else {"_raw": args}))
    return "\n".join(t for t in texts if t), tools


def classify_sse_response(body: bytes) -> Optional[LLMResponse]:
    """Reassemble the text + tool calls of an OpenAI or Anthropic SSE stream."""
    try:
        raw = body.decode("utf-8", errors="replace")
    except Exception:
        return None
    kind: Optional[str] = None
    texts: List[str] = []
    oa_tools: dict[int, dict] = {}
    an_tools: dict[int, dict] = {}
    for line in raw.splitlines():
        if not line.startswith("data:"):
            continue
        payload = line[5:].strip()
        if not payload or payload == "[DONE]":
            continue
        try:
            ev = json.loads(payload)
        except Exception:
            continue
        if not isinstance(ev, dict):
            continue
        if isinstance(ev.get("choices"), list):
            kind = kind or "openai_chat_sse"
            for ch in ev["choices"]:
                delta = (ch or {}).get("delta") or {}
                if isinstance(delta.get("content"), str):
                    texts.append(delta["content"])
                for tc in delta.get("tool_calls") or []:
                    idx = tc.get("index", 0)
                    slot = oa_tools.setdefault(idx, {"name": "", "arguments": ""})
                    fn = tc.get("function") or {}
                    slot["name"] = slot["name"] or fn.get("name", "")
                    slot["arguments"] += fn.get("arguments", "") or ""
        elif isinstance(ev.get("type"), str) and ev["type"].startswith(("message_", "content_block_")):
            kind = kind or "anthropic_messages_sse"
            t = ev["type"]
            idx = ev.get("index", 0)
            if t == "content_block_start":
                cb = ev.get("content_block") or {}
                if cb.get("type") == "tool_use":
                    an_tools[idx] = {"name": cb.get("name", ""), "arguments": ""}
                elif cb.get("type") == "text" and cb.get("text"):
                    texts.append(cb["text"])
            elif t == "content_block_delta":
                d = ev.get("delta") or {}
                if d.get("type") == "text_delta":
                    texts.append(d.get("text", ""))
                elif d.get("type") == "input_json_delta" and idx in an_tools:
                    an_tools[idx]["arguments"] += d.get("partial_json", "") or ""
    if kind is None:
        return None
    tools: List[ToolCall] = []
    for slot in list(oa_tools.values()) + list(an_tools.values()):
        try:
            args: Any = json.loads(slot["arguments"]) if slot["arguments"] else {}
        except Exception:
            args = {"_raw": slot["arguments"]}
        tools.append(ToolCall(name=slot["name"], arguments=args if isinstance(args, dict) else {"_raw": args}))
    return LLMResponse(kind=kind, text="".join(texts), tool_calls=tools)
