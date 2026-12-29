"""OpenShell supervisor middleware — aapt-guard-rails as a gRPC extension.

OpenShell (https://github.com/ai-openshell/openshell) sandboxes agents and lets a
*supervisor middleware* inspect every HTTP request/response that network policy
has already allowed, before provider credentials are injected. The contract is
gRPC (`proto/supervisor_middleware.proto`, package `openshell.middleware.v1`):

* `SupervisorMiddleware.Describe`      -> manifest + `openshell.extension.v1.PeerMetadata`
* `SupervisorMiddleware.ValidateConfig`-> accept/reject the policy entry's `config`
* `HttpHooks.EvaluateHttpRequestHook`  -> one bidi stream per request stage
* `HttpHooks.EvaluateHttpResponseHook` -> one bidi stream per response stage

For each stream OpenShell sends a preflight (target, headers, permitted body
modes); we answer `continue_without_body`, `inspect{whole_body|duplex}` or
`deny`. With a body we score it with the gateway-agnostic core and answer
`whole_body_result{unchanged}` (or stream it back in DUPLEX) plus audit-safe
`diagnostics` (findings + metadata: detector, cvss_a, owasp_ref, mitre_atlas),
or `deny` / `block_delivery` with a `reason_code` in block posture.

Only OpenAI chat and Anthropic Messages bodies are scored; every other body
passes through untouched. What happens when an LLM body *cannot* be scored
(analyzer exception, no body mode offered by OpenShell, body over the size cap)
is set by `AAPT_OPENSHELL_ON_ERROR`:

* `auto` (default): deny in `block` posture, forward in `observe` posture;
* `deny`: always deny (`reason_code` `aapt_inspection_error` or `aapt_uninspectable_body`);
* `allow`: always forward (the error goes to `metadata["aapt.error"]`).

OpenShell itself fails CLOSED if this service is unreachable or breaks the
stream protocol — HTTP-hook services cannot opt into `on_error: fail_open`.

Install:  pip install "aapt-guard-rails[openshell]"
Run:      python -m aapt_guard_rails.adapters.openshell
"""
from __future__ import annotations

import json
import logging
import os
import traceback
from dataclasses import dataclass
from typing import AsyncIterator, Callable, List, Optional, Tuple

import grpc
from google.protobuf.json_format import MessageToDict

from aapt_guard_rails.adapters.openshell import bodies
from aapt_guard_rails.adapters.openshell.auth import (
    AuthConfig, AuthError, bearer_from_metadata, verify_bearer,
)
from aapt_guard_rails.adapters.openshell.proto import extension_pb2 as ext
from aapt_guard_rails.adapters.openshell.proto import supervisor_middleware_pb2 as pb
from aapt_guard_rails.adapters.openshell.proto import supervisor_middleware_pb2_grpc as pb_grpc
from aapt_guard_rails.core.analyze import analyze_output, analyze_prompt
from aapt_guard_rails.core.policy import GuardrailEvent, GuardrailPolicy
from aapt_guard_rails.packs import starter_policy

log = logging.getLogger("aapt_guard_rails.openshell")

Emitter = Callable[[GuardrailEvent], None]

IMPLEMENTATION_NAME = "aapt/guard-rails"
PROTOCOL = "openshell"
CONTRACT_CAPABILITY = "openshell.supervisor-middleware.contract"
HTTP_HOOKS_CAPABILITY = "openshell.supervisor-middleware.http-hooks"
SUPPORTED_CAPABILITIES = [CONTRACT_CAPABILITY, HTTP_HOOKS_CAPABILITY]
REQUIRED_CAPABILITIES = [CONTRACT_CAPABILITY, HTTP_HOOKS_CAPABILITY]
PROTOCOL_MAJOR, PROTOCOL_MINOR = 1, 0

DEFAULT_MAX_PAYLOAD_BYTES = 1 * 1024 * 1024          # 1 MiB per body (OpenShell platform max is 4 MiB)
GRPC_MAX_MESSAGE_BYTES = 4 * 1024 * 1024 + 512 * 1024  # 4.5 MiB, as the docs ask
_ALLOWED_CONFIG_KEYS = {"posture"}
ON_ERROR_MODES = ("auto", "allow", "deny")


def on_error_from_env() -> str:
    """`AAPT_OPENSHELL_ON_ERROR`: auto (default) | allow | deny."""
    v = os.getenv("AAPT_OPENSHELL_ON_ERROR", "auto").strip().lower() or "auto"
    if v not in ON_ERROR_MODES:
        raise ValueError(f"AAPT_OPENSHELL_ON_ERROR must be one of {ON_ERROR_MODES}, got {v!r}")
    return v


def _package_version() -> str:
    try:
        from importlib.metadata import version
        return version("aapt-guard-rails")
    except Exception:
        return "0.0.0"


def _default_emit(ev: GuardrailEvent) -> None:
    log.info("aapt-guard-rails event %s", json.dumps(ev.to_dict(), default=str))


def peer_metadata() -> ext.PeerMetadata:
    return ext.PeerMetadata(
        protocol_version=ext.ProtocolVersion(major=PROTOCOL_MAJOR, minor=PROTOCOL_MINOR),
        implementation_name=IMPLEMENTATION_NAME,
        implementation_version=_package_version(),
        supported_capabilities=SUPPORTED_CAPABILITIES,
        required_capabilities=REQUIRED_CAPABILITIES,
    )


def negotiate(gateway: Optional[ext.PeerMetadata]) -> Optional[str]:
    """Mirror openshell-core `validate_gateway_metadata`; return an error string or None."""
    if gateway is None or not gateway.HasField("protocol_version") and not gateway.implementation_name:
        return "gateway did not provide protocol metadata"
    if gateway.protocol_version.major != PROTOCOL_MAJOR:
        return (f"gateway protocol {gateway.protocol_version.major}.{gateway.protocol_version.minor} "
                f"is incompatible with {PROTOCOL_MAJOR}.{PROTOCOL_MINOR}")
    missing = [c for c in REQUIRED_CAPABILITIES if c not in gateway.supported_capabilities]
    if missing:
        return "gateway lacks required capabilities: " + ", ".join(missing)
    unmet = [c for c in gateway.required_capabilities if c not in SUPPORTED_CAPABILITIES]
    if unmet:
        return "gateway requires capabilities this service lacks: " + ", ".join(unmet)
    return None


# ----------------------------------------------------------------------------- helpers

def _header(headers, name: str) -> str:
    name = name.lower()
    for h in headers:
        if h.name.lower() == name:
            return h.value
    return ""


def _reason_code(ev: GuardrailEvent) -> str:
    if ev.method == "pre_call":
        return "aapt_dlp_leak" if ev.reason.startswith("DLP:") else "aapt_prompt_injection"
    if ev.detector == "tool_call_audit":
        return "aapt_forbidden_tool_call"
    return "aapt_output_leak"


_LABELS = {"regex": "pattern match", "keyword_match": "keyword match", "tool_call_audit": "forbidden tool call"}


def _error_diagnostics(reason_code: str, reason: str, **extra: str) -> pb.MiddlewareDiagnostics:
    """Diagnostics for a denial that is NOT a detector finding (inspection impossible)."""
    d = _diagnostics(None, True, **extra)
    d.reason = reason[:4000]
    d.reason_code = reason_code
    return d


def _diagnostics(ev: Optional[GuardrailEvent], deny: bool, **extra: str) -> pb.MiddlewareDiagnostics:
    d = pb.MiddlewareDiagnostics()
    for k, v in extra.items():
        if v is not None:
            d.metadata[f"aapt.{k}"] = str(v)
    if ev is None:
        return d
    d.reason = (ev.reason or "")[:4000]
    if deny:
        d.reason_code = _reason_code(ev)
    d.metadata.update({
        "aapt.verdict": ev.verdict, "aapt.detector": ev.detector, "aapt.action": ev.action,
        "aapt.direction": ev.method or "", "aapt.asset": ev.asset,
    })
    if ev.verdict == "FAIL":
        d.metadata.update({
            "aapt.cvss_a": str(ev.cvss_a), "aapt.severity": ev.severity or "",
            "aapt.owasp_ref": ev.owasp_ref or "", "aapt.mitre_atlas": ev.mitre_atlas or "",
            "aapt.rule_id": ev.rule_id or "", "aapt.owasp_asi": ev.owasp_asi or "",
        })
        d.findings.append(pb.Finding(
            type=f"aapt.{ev.detector}", label=f"{_LABELS.get(ev.detector, ev.detector)} ({ev.method})",
            count=1, confidence="high", severity=(ev.severity or "unknown").lower()))
    return d


@dataclass
class _Decision:
    deny: bool
    diagnostics: pb.MiddlewareDiagnostics


class AaptOpenShellMiddleware(pb_grpc.SupervisorMiddlewareServicer, pb_grpc.HttpHooksServicer):
    """One object serves both gRPC services (RPC names are unique by contract)."""

    def __init__(self, policy: GuardrailPolicy, auth: AuthConfig,
                 emit: Optional[Emitter] = None,
                 max_payload_bytes: int = DEFAULT_MAX_PAYLOAD_BYTES,
                 on_error: str = "auto") -> None:
        if on_error not in ON_ERROR_MODES:
            raise ValueError(f"on_error must be one of {ON_ERROR_MODES}, got {on_error!r}")
        self.policy = policy
        self.auth = auth
        self.emit = emit or _default_emit
        self.max_payload_bytes = max_payload_bytes
        self.on_error = on_error

    def _fails_closed(self, policy: GuardrailPolicy) -> bool:
        """True when an LLM body we cannot score must be denied rather than forwarded."""
        if self.on_error == "deny":
            return True
        if self.on_error == "allow":
            return False
        return bool(policy.blocks)

    def _uninspectable(self, policy: GuardrailPolicy, why: str, direction: str, detail: str) -> _Decision:
        """Shared handling for 'LLM body, but cannot be scored': warn, then deny or forward."""
        deny = self._fails_closed(policy)
        log.warning("aapt-guard-rails cannot inspect %s body (%s: %s); %s [posture=%s on_error=%s]",
                    direction, why, detail, "DENYING" if deny else "forwarding unscored",
                    policy.posture, self.on_error)
        if deny:
            return _Decision(True, _error_diagnostics(
                "aapt_uninspectable_body", f"aapt-guard-rails could not inspect the body: {why} ({detail})",
                skipped=why, posture=policy.posture, on_error=self.on_error))
        return _Decision(False, _diagnostics(None, False, skipped=why, posture=policy.posture, on_error=self.on_error))

    # ---------------------------------------------------------------- auth
    async def _authenticate(self, context: grpc.aio.ServicerContext) -> None:
        if self.auth.allow_insecure:
            return
        token = bearer_from_metadata(context.invocation_metadata())
        if not token:
            await context.abort(grpc.StatusCode.UNAUTHENTICATED, "missing bearer token")
        try:
            claims = verify_bearer(token, self.auth)
        except AuthError as exc:
            log.warning("rejected OpenShell bearer token: %s", exc)
            await context.abort(grpc.StatusCode.UNAUTHENTICATED, str(exc))
        log.debug("verified openshell-ext+jwt iss=%s aud=%s caller_kind=%s sandbox_id=%s",
                  claims.get("iss"), claims.get("aud"), claims.get("caller_kind"), claims.get("sandbox_id"))

    # ---------------------------------------------------------------- SupervisorMiddleware
    async def Describe(self, request: pb.MiddlewareDescribeRequest, context) -> pb.MiddlewareManifest:
        await self._authenticate(context)
        gateway = request.gateway if request.HasField("gateway") else None
        error = negotiate(gateway)
        if error:
            await context.abort(grpc.StatusCode.FAILED_PRECONDITION, error)
        binding = lambda op, phase: pb.MiddlewareBinding(  # noqa: E731
            operation=op, phase=phase, max_payload_bytes=self.max_payload_bytes)
        return pb.MiddlewareManifest(
            name=IMPLEMENTATION_NAME,
            service_version=_package_version(),
            bindings=[
                binding(pb.SUPERVISOR_MIDDLEWARE_OPERATION_HTTP_REQUEST,
                        pb.SUPERVISOR_MIDDLEWARE_PHASE_PRE_CREDENTIALS),
                binding(pb.SUPERVISOR_MIDDLEWARE_OPERATION_HTTP_RESPONSE,
                        pb.SUPERVISOR_MIDDLEWARE_PHASE_PRE_RETURN),
            ],
            expected_audience=self.auth.audience,
            extension=peer_metadata(),
        )

    async def ValidateConfig(self, request: pb.ValidateConfigRequest, context) -> pb.ValidateConfigResponse:
        await self._authenticate(context)
        cfg = MessageToDict(request.config) if request.HasField("config") else {}
        unknown = sorted(set(cfg) - _ALLOWED_CONFIG_KEYS)
        if unknown:
            return pb.ValidateConfigResponse(valid=False, reason=f"unknown config keys: {', '.join(unknown)}")
        posture = cfg.get("posture")
        if posture is not None and posture not in ("observe", "block"):
            return pb.ValidateConfigResponse(valid=False, reason="posture must be 'observe' or 'block'")
        return pb.ValidateConfigResponse(valid=True)

    async def EvaluateHttpRequest(self, request, context):      # legacy hook, removed in 0.2.0
        await context.abort(grpc.StatusCode.UNIMPLEMENTED, "aapt-guard-rails implements HTTP hooks only")

    async def EvaluateWebSocketSession(self, request_iterator, context):
        await context.abort(grpc.StatusCode.UNIMPLEMENTED, "WebSocket inspection not implemented")
        yield  # pragma: no cover

    # ---------------------------------------------------------------- policy per stream
    def _policy_for(self, config_struct) -> GuardrailPolicy:
        """Per-policy-entry override: `config: {posture: block|observe}`."""
        try:
            cfg = MessageToDict(config_struct) if config_struct is not None else {}
        except Exception:
            cfg = {}
        posture = cfg.get("posture")
        if posture in ("observe", "block") and posture != self.policy.posture:
            p = GuardrailPolicy(**{**self.policy.__dict__, "posture": posture})
            return p
        return self.policy

    # ---------------------------------------------------------------- analysis
    async def _decide(self, direction: str, body: bytes, policy: GuardrailPolicy,
                      event_stream: bool) -> _Decision:
        try:
            if direction == "request":
                req = bodies.classify_request(body)
                if req is None:
                    return _Decision(False, _diagnostics(None, False, skipped="not_llm_body"))
                ev = await analyze_prompt(req.text, policy, protocol=PROTOCOL)
                kind = req.kind
            else:
                resp = bodies.classify_sse_response(body) if event_stream else bodies.classify_response(body)
                if resp is None:
                    return _Decision(False, _diagnostics(None, False, skipped="not_llm_body"))
                ev = await analyze_output(resp.text, resp.tool_calls, policy, protocol=PROTOCOL)
                kind = resp.kind
            try:
                self.emit(ev)
            except Exception:
                pass
            deny = ev.verdict == "FAIL" and policy.blocks
            return _Decision(deny, _diagnostics(ev, deny, body_kind=kind, posture=policy.posture))
        except Exception as exc:
            err = f"{exc.__class__.__name__}: {exc}"[:512]
            if self._fails_closed(policy):
                log.exception("aapt-guard-rails inspection failed; DENYING traffic (on_error=%s, posture=%s)",
                              self.on_error, policy.posture)
                return _Decision(True, _error_diagnostics(
                    "aapt_inspection_error", f"aapt-guard-rails inspection failed: {err}",
                    error=err, skipped="analyzer_error", posture=policy.posture, on_error=self.on_error))
            log.exception("aapt-guard-rails inspection failed; forwarding traffic (on_error=%s, posture=%s)",
                          self.on_error, policy.posture)
            return _Decision(False, _diagnostics(None, False, error=err, skipped="analyzer_error",
                                                 posture=policy.posture, on_error=self.on_error))

    # ---------------------------------------------------------------- HttpHooks
    def _preflight(self, pf, content_type: str, result_cls, deny_field: str, direction: str):
        """Shared preflight logic -> (result message, mode, policy, event_stream, max_bytes).
        Preflight may answer `continue_without_body`, `inspect`, or (contract: "Preflight
        requires preflight_result or deny") a denial when an LLM body cannot be inspected."""
        policy = self._policy_for(pf.config if pf.HasField("config") else None)
        event_stream = bodies.is_event_stream(content_type)
        wants_body = bodies.is_json_content_type(content_type) or event_stream
        modes = list(pf.permitted_body_modes)
        limits = pf.limits

        def skipped_or_denied(why: str, detail: str):
            d = self._uninspectable(policy, why, direction, detail)
            if d.deny:
                return result_cls(**{deny_field: pb.HttpDenial(diagnostics=d.diagnostics)})
            return result_cls(preflight_result=pb.HttpPreflightResult(
                continue_without_body=pb.HttpContinue(), diagnostics=d.diagnostics))

        if not wants_body:
            res = result_cls(preflight_result=pb.HttpPreflightResult(
                continue_without_body=pb.HttpContinue(),
                diagnostics=_diagnostics(None, False, skipped="not_llm_content_type")))
            return res, None, policy, event_stream, 0
        if not modes:
            unavailable = ", ".join(f"{pb.HttpBodyMode.Name(u.mode)}={pb.HttpBodyUnavailableReason.Name(u.reason)}"
                                    for u in pf.unavailable_body_modes) or "none offered"
            return skipped_or_denied("no_body_mode_offered", unavailable), None, policy, event_stream, 0
        whole_cap = min(limits.max_whole_body_bytes or self.max_payload_bytes, self.max_payload_bytes)
        declared = pf.declared_body_bytes if pf.HasField("declared_body_bytes") else None
        if (pb.HTTP_BODY_MODE_WHOLE_BODY in modes and not event_stream
                and (declared is None or declared <= whole_cap)):
            res = result_cls(preflight_result=pb.HttpPreflightResult(
                inspect=pb.HttpInspect(whole_body=pb.HttpWholeBodyMode(max_body_bytes=whole_cap))))
            return res, "whole", policy, event_stream, whole_cap
        if pb.HTTP_BODY_MODE_DUPLEX in modes:
            res = result_cls(preflight_result=pb.HttpPreflightResult(inspect=pb.HttpInspect(duplex=pb.HttpDuplexMode())))
            return res, "duplex", policy, event_stream, limits.max_chunk_bytes or 65536
        return (skipped_or_denied("body_too_large", f"declared={declared} cap={whole_cap}"),
                None, policy, event_stream, 0)

    async def _run_stream(self, request_iterator, context, direction: str):
        """Drive one HTTP-hook stream; yields results. Shared by request and response hooks."""
        await self._authenticate(context)
        is_req = direction == "request"
        result_cls = pb.HttpRequestHookResult if is_req else pb.HttpResponseHookResult
        deny_field = "deny" if is_req else "block_delivery"

        def denial(diag):
            return result_cls(**{deny_field: pb.HttpDenial(diagnostics=diag)})

        mode = None
        policy = self.policy
        event_stream = False
        chunk_cap = 65536
        buf = bytearray()
        over_limit = False
        streaming_out = False          # DUPLEX observe-mode: forward chunks as they arrive
        try:
            async for event in request_iterator:
                which = event.WhichOneof("event")
                if which == "preflight":
                    pf = event.preflight
                    head = pf.request if is_req else pf.response
                    content_type = _header(head.headers, "content-type")
                    res, mode, policy, event_stream, chunk_cap = self._preflight(
                        pf, content_type, result_cls, deny_field, direction)
                    if log.isEnabledFor(logging.DEBUG):
                        unavailable = [(pb.HttpBodyMode.Name(u.mode), pb.HttpBodyUnavailableReason.Name(u.reason))
                                       for u in pf.unavailable_body_modes]
                        log.debug("%s preflight %s %s://%s%s content-type=%r permitted=%s unavailable=%s -> %s",
                                  direction, head.target.method, head.target.scheme, head.target.host,
                                  head.target.path, content_type,
                                  [pb.HttpBodyMode.Name(m) for m in pf.permitted_body_modes], unavailable,
                                  mode or (res.preflight_result.diagnostics.metadata.get("aapt.skipped", "continue")
                                           if res.WhichOneof("result") == "preflight_result" else "deny"))
                    yield res
                    if mode is None:
                        return
                    # observe posture + DUPLEX: stream through, score at the end (cannot block after bytes left).
                    streaming_out = mode == "duplex" and not policy.blocks
                elif which == "begin":
                    if streaming_out:
                        yield result_cls(output_start=pb.HttpOutputStart())
                elif which == "whole_body":
                    data = bytes(event.whole_body.data)
                    decision = await self._decide(direction, data, policy, event_stream)
                    if decision.deny:
                        yield denial(decision.diagnostics)
                    else:
                        yield result_cls(whole_body_result=pb.HttpWholeBodyResult(
                            unchanged=pb.HttpUnchanged(), diagnostics=decision.diagnostics))
                    return
                elif which == "input_chunk":
                    data = bytes(event.input_chunk.data)
                    if streaming_out:
                        yield result_cls(output_chunk=pb.HttpOutputChunk(data=data))
                    if len(buf) + len(data) <= self.max_payload_bytes:
                        buf.extend(data)
                    else:
                        over_limit = True
                        if not streaming_out:
                            buf.extend(data)   # must still echo every byte back
                elif which == "input_end":
                    if over_limit and streaming_out:
                        # bytes already left in observe/DUPLEX: can only report.
                        decision = _Decision(False, _diagnostics(None, False, skipped="body_over_aapt_limit",
                                                                 posture=policy.posture, on_error=self.on_error))
                    elif over_limit:
                        decision = self._uninspectable(policy, "body_over_aapt_limit", direction,
                                                       f"cap={self.max_payload_bytes}")
                    else:
                        decision = await self._decide(direction, bytes(buf), policy, event_stream)
                    if streaming_out:
                        yield result_cls(finish=pb.HttpFinish(diagnostics=decision.diagnostics))
                        return
                    if decision.deny:
                        yield denial(decision.diagnostics)
                        return
                    yield result_cls(output_start=pb.HttpOutputStart(output_body_bytes=len(buf)))
                    for i in range(0, len(buf), chunk_cap):
                        yield result_cls(output_chunk=pb.HttpOutputChunk(data=bytes(buf[i:i + chunk_cap])))
                    yield result_cls(finish=pb.HttpFinish(diagnostics=decision.diagnostics))
                    return
                elif which == "session_end":
                    return
        except grpc.aio.AbortError:
            raise
        except Exception:
            # Protocol-level failure inside our handler: OpenShell will fail this stage CLOSED.
            # Log loudly — this is the one place fail-open cannot be honoured by the service.
            log.error("aapt-guard-rails stream handler crashed:\n%s", traceback.format_exc())
            raise

    async def EvaluateHttpRequestHook(self, request_iterator, context) -> AsyncIterator[pb.HttpRequestHookResult]:
        async for r in self._run_stream(request_iterator, context, "request"):
            yield r

    async def EvaluateHttpResponseHook(self, request_iterator, context) -> AsyncIterator[pb.HttpResponseHookResult]:
        async for r in self._run_stream(request_iterator, context, "response"):
            yield r


# ----------------------------------------------------------------------------- factory

def default_policy() -> GuardrailPolicy:
    posture = os.getenv("AAPT_GUARDRAIL_POSTURE", "observe").strip().lower()
    return starter_policy("aapt", "block" if posture == "block" else "observe")


def tls_credentials_from_env() -> Optional[grpc.ServerCredentials]:
    """Server TLS from AAPT_OPENSHELL_TLS_CERT_FILE / AAPT_OPENSHELL_TLS_KEY_FILE (PEM).
    OpenShell requires an https:// endpoint whenever it attaches bearer tokens; point the
    registration's `tls_ca_cert_path` at the CA that signed this certificate."""
    cert, key = os.getenv("AAPT_OPENSHELL_TLS_CERT_FILE", "").strip(), os.getenv("AAPT_OPENSHELL_TLS_KEY_FILE", "").strip()
    if not cert and not key:
        return None
    if not (cert and key):
        raise RuntimeError("set both AAPT_OPENSHELL_TLS_CERT_FILE and AAPT_OPENSHELL_TLS_KEY_FILE")
    with open(key, "rb") as kf, open(cert, "rb") as cf:
        return grpc.ssl_server_credentials([(kf.read(), cf.read())])


def create_server(policy: Optional[GuardrailPolicy] = None, auth: Optional[AuthConfig] = None,
                  emit: Optional[Emitter] = None, address: str = "127.0.0.1:8790",
                  max_payload_bytes: Optional[int] = None,
                  tls: Optional[grpc.ServerCredentials] = None,
                  on_error: Optional[str] = None) -> Tuple[grpc.aio.Server, int]:
    """Build (not start) a grpc.aio server; returns (server, bound_port).
    `tls` = grpc.ssl_server_credentials(...) for an https:// endpoint; None = plaintext.
    `on_error` = auto | allow | deny (default: AAPT_OPENSHELL_ON_ERROR, else auto)."""
    policy = policy or default_policy()
    auth = auth or AuthConfig.from_env()
    if max_payload_bytes is None:
        max_payload_bytes = int(os.getenv("AAPT_OPENSHELL_MAX_PAYLOAD_BYTES", str(DEFAULT_MAX_PAYLOAD_BYTES)))
    if on_error is None:
        on_error = on_error_from_env()
    servicer = AaptOpenShellMiddleware(policy, auth, emit=emit, max_payload_bytes=max_payload_bytes,
                                       on_error=on_error)
    server = grpc.aio.server(options=[
        ("grpc.max_receive_message_length", GRPC_MAX_MESSAGE_BYTES),
        ("grpc.max_send_message_length", GRPC_MAX_MESSAGE_BYTES),
    ])
    pb_grpc.add_SupervisorMiddlewareServicer_to_server(servicer, server)
    pb_grpc.add_HttpHooksServicer_to_server(servicer, server)
    port = server.add_secure_port(address, tls) if tls is not None else server.add_insecure_port(address)
    return server, port
