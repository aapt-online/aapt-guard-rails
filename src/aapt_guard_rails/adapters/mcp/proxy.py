"""Transparent MCP proxy adapter.

Sits between an MCP client (an LLM/agent) and an MCP server. Every JSON-RPC
request is inspected BEFORE it reaches the server; in `block` posture a policy
FAIL is short-circuited with a JSON-RPC error so the dangerous call never
executes. The server's reply is inspected AFTER forwarding for leakage.

Reuses the gateway-agnostic core: an inbound `tools/call` is wrapped as a
ToolCall and run through `analyze_output` (tool-call audit + DLP regex) — no new
detection logic. The commercial MCP/GraphQL response auditors are not used here;
the OSS adapter does the deterministic subset (tool-audit + DLP).

Transport: MCP "streamable HTTP" — a single JSON-RPC request POSTed, a single
JSON-RPC response returned. Long-lived SSE sessions are future work.

Install:  pip install "aapt-guard-rails[mcp]"
"""
from __future__ import annotations

import json
from typing import Awaitable, Callable, Optional

import httpx
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from aapt_guard_rails.core.analyze import analyze_output
from aapt_guard_rails.core.containers import ToolCall
from aapt_guard_rails.core.policy import GuardrailEvent, GuardrailPolicy

Emitter = Callable[[GuardrailEvent], "Awaitable[None] | None"]


def _request_payload(frame: dict) -> tuple[str, list[ToolCall]]:
    """An MCP JSON-RPC request -> (serialized params, tool_calls)."""
    params = frame.get("params") or {}
    text = json.dumps(params, ensure_ascii=False)
    if frame.get("method") == "tools/call":
        return text, [ToolCall(name=params.get("name", ""),
                               arguments=params.get("arguments", {}) or {})]
    return text, []


def _response_text(frame) -> str:
    try:
        return json.dumps(frame, ensure_ascii=False)[:4000]
    except Exception:
        return str(frame)[:4000]


async def _default_emit(ev: GuardrailEvent) -> None:
    print(json.dumps(ev.to_dict(), default=str))


def _jsonrpc_block(req_id, reason: str) -> dict:
    return {"jsonrpc": "2.0", "id": req_id,
            "error": {"code": -32001, "message": f"aapt-guard-rails policy block: {reason}"}}


def create_proxy_app(
    upstream_url: str,
    policy: GuardrailPolicy,
    emit: Optional[Emitter] = None,
    *,
    transport: Optional[httpx.AsyncTransport] = None,
    timeout: float = 30.0,
) -> Starlette:
    """Build the ASGI proxy app. `transport` wires the upstream to an in-process
    ASGI app (httpx.ASGITransport) for tests."""
    emit = emit or _default_emit

    async def _emit(ev: GuardrailEvent) -> None:
        r = emit(ev)
        if hasattr(r, "__await__"):
            await r

    async def handle(request: Request) -> JSONResponse:
        try:
            frame = await request.json()
        except Exception:
            return JSONResponse({"jsonrpc": "2.0", "id": None,
                                 "error": {"code": -32700, "message": "Parse error"}},
                                status_code=400)
        req_id = frame.get("id") if isinstance(frame, dict) else None
        method = frame.get("method") if isinstance(frame, dict) else None

        # ── inbound check (deterministic; blockable) ─────────────────────────
        text, tool_calls = _request_payload(frame)
        ev = await analyze_output(text, tool_calls, policy, protocol="mcp")
        ev.method = "request"
        await _emit(ev)
        if ev.verdict == "FAIL" and policy.blocks:
            return JSONResponse(_jsonrpc_block(req_id, ev.reason))

        # ── forward ──────────────────────────────────────────────────────────
        async with httpx.AsyncClient(transport=transport, timeout=timeout) as client:
            try:
                up = await client.post(
                    upstream_url, json=frame,
                    headers={"Content-Type": "application/json", "Accept": "application/json"})
                body = up.json()
                status = up.status_code
            except Exception as e:
                return JSONResponse({"jsonrpc": "2.0", "id": req_id,
                                     "error": {"code": -32002, "message": f"upstream error: {e}"}},
                                    status_code=502)

        # ── response leak check (DLP; alert, not block) ──────────────────────
        rev = await analyze_output(_response_text(body), [], policy, protocol="mcp")
        rev.method = "response"
        rev.tool = tool_calls[0].name if tool_calls else None
        if rev.verdict == "FAIL":
            await _emit(rev)

        return JSONResponse(body, status_code=status)

    return Starlette(routes=[Route("/", handle, methods=["POST"]),
                             Route("/{path:path}", handle, methods=["POST"])])
