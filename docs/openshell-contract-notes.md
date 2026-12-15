# OpenShell supervisor-middleware contract — research notes for the `[openshell]` adapter

Spike date: 2026-12-12. OpenShell version studied: **v0.1.12** (latest release;
docs at https://docs.nvidia.com/openshell/latest/, page index
https://docs.nvidia.com/openshell/latest/llms.txt). Sources are quoted with URLs;
repo files were read at tag `v0.1.12` via `raw.githubusercontent.com` and `gh api`.

## 0. Verdict in one paragraph

The contract is **gRPC-only** (protobuf, package `openshell.middleware.v1`, two
services on one endpoint). There is no HTTP/JSON middleware protocol. A thin
Python `grpcio` service wrapping the existing analyzers *is* feasible in a day,
so Step 2 went ahead: `src/aapt_guard_rails/adapters/openshell/` implements the
current ("HTTP hooks") flavour of the contract. Everything below marked
**[docs]** was verified against the published docs and the v0.1.12 proto/source;
**[real]** = verified against a running OpenShell 0.1.12 gateway (§9).

## 1. Where middleware sits, what it may do **[docs]**

> "The sandbox supervisor calls middleware after it checks network policy and
> before it forwards traffic to the external service … OpenShell injects provider
> credentials after request middleware runs, so middleware never sees them."
> — https://docs.nvidia.com/openshell/latest/extensibility/supervisor-middleware

> "Each middleware decides whether to allow, deny, or change the traffic. A
> denial blocks the request even when network policy allows it. If middleware
> fails or its service is unavailable, OpenShell blocks the affected traffic by
> default." — same page

> "Middleware can handle three operations: HTTP requests, HTTP responses, and
> the text messages an agent sends over a WebSocket connection." — same page

Limitations that matter to us (same page): no inspection of compressed /
partial / `Cache-Control: no-transform` responses, nor of `tls: skip`, h2c, raw
TCP, SQL passthrough; WebSocket binary and server→client messages are invisible.

## 2. Wire protocol: gRPC, two services, one endpoint **[docs]**

> "A middleware service is a gRPC server that implements the services in
> `proto/supervisor_middleware.proto`." — supervisor-middleware page

> "External extensions implement protobuf-defined gRPC services. … Supervisor
> middleware: TCP with `http://` or `https://`. The endpoint must be reachable
> from both the gateway and supervisors, so Unix sockets are not supported."
> — https://docs.nvidia.com/openshell/latest/extensibility/overview#grpc-and-transports

Proto: https://github.com/ai-openshell/openshell/blob/v0.1.12/proto/supervisor_middleware.proto
(1205 lines, imports `extension.proto`, `google/protobuf/struct.proto`,
`google/protobuf/duration.proto`). Vendored unchanged under
`src/aapt_guard_rails/adapters/openshell/proto/`.

```proto
service SupervisorMiddleware {
  rpc Describe(MiddlewareDescribeRequest) returns (MiddlewareManifest);
  rpc ValidateConfig(ValidateConfigRequest) returns (ValidateConfigResponse);
  rpc EvaluateHttpRequest(HttpRequestEvaluation) returns (HttpRequestResult) { option deprecated = true; }  // legacy, gone in 0.2.0
  rpc EvaluateWebSocketSession(stream WebSocketSessionEvent) returns (stream WebSocketSessionEventResult);
}
service HttpHooks {   // "shares SupervisorMiddleware's registration, discovery, configuration, and endpoint"
  rpc EvaluateHttpRequestHook(stream HttpRequestHookEvent) returns (stream HttpRequestHookResult);
  rpc EvaluateHttpResponseHook(stream HttpResponseHookEvent) returns (stream HttpResponseHookResult);
}
service HttpResponsePreReturn { option deprecated = true; rpc Evaluate(stream HttpResponseEvent) returns (stream HttpResponseEventResult); }
```

Proto comment worth knowing: "Every RPC name must therefore be unique across all
services in this package" because Python/Go generated servers name handlers
after the RPC alone — so one Python object can implement both services (we do).

> "Most gRPC servers reject incoming messages larger than 4 MiB by default.
> Raise your server's limit to at least 4.5 MiB" — supervisor-middleware page.
> We set `grpc.max_{receive,send}_message_length` = 4 MiB + 512 KiB.

Legacy vs current: "HTTP middleware uses the HTTP hooks or the legacy HTTP
hooks. The HTTP hooks stream request and response bodies of any size and always
fail closed. The legacy HTTP hooks are deprecated for removal in 0.2.0." We
implement HTTP hooks only (as the v0.1.12 content-guard example does) and
return `UNIMPLEMENTED` for the legacy unary RPC.

## 3. `Describe` / `PeerMetadata` manifest **[docs]**

`extension.proto` (package `openshell.extension.v1`):

```proto
message ProtocolVersion { uint32 major = 1; uint32 minor = 2; }
message PeerMetadata {
  ProtocolVersion protocol_version = 1;
  string implementation_name = 2;        // e.g. "openshell/docker"
  string implementation_version = 3;     // diagnostics only
  repeated string supported_capabilities = 4;
  repeated string required_capabilities = 5;   // "Capabilities that the opposite peer must advertise."
}
```

`MiddlewareManifest { name; service_version (deprecated); repeated MiddlewareBinding bindings;
string expected_audience; PeerMetadata extension; }` and
`MiddlewareBinding { SupervisorMiddlewareOperation operation; SupervisorMiddlewarePhase phase;
uint64 max_payload_bytes; google.protobuf.Duration request_timeout = 104; }`.

Capability strings (from `crates/openshell-core/src/extension_protocol.rs`):
base `openshell.supervisor-middleware.contract` (= `openshell.<family>.contract`),
HTTP hooks `openshell.supervisor-middleware.http-hooks`. The example's
`http_hooks_middleware_metadata()` puts the contract in `required_capabilities`
and **also pushes the http-hooks capability into `required_capabilities`**:

> "In `Describe`, add `openshell.supervisor-middleware.http-hooks` to both
> `extension.supported_capabilities` and `extension.required_capabilities`. This
> selects the `HttpHooks` RPCs for all HTTP bindings in your service. Older
> gateways and supervisors refuse the service because they do not support this
> capability." — https://docs.nvidia.com/openshell/latest/extensibility/supervisor-middleware/operations#http

Negotiation: "Every extension returns protocol `1.0` … OpenShell accepts
compatible minor versions when both capability requirements are satisfied. It
rejects different major versions, missing metadata, or an unmet required
capability during startup." The gateway's own metadata (`gateway_metadata()`)
advertises `implementation_name = "openshell/gateway"`, supports contract +
http-hooks, requires contract. The example's `describe` calls
`validate_gateway_metadata` and returns `FAILED_PRECONDITION` with
"gateway did not provide protocol metadata" when `request.gateway` is missing.
Our `negotiate()` mirrors that (major==1, our required ⊆ gateway.supported,
gateway.required ⊆ our supported).

Bindings we advertise: `HTTP_REQUEST/PRE_CREDENTIALS` and
`HTTP_RESPONSE/PRE_RETURN`, `max_payload_bytes` = 1 MiB (env
`AAPT_OPENSHELL_MAX_PAYLOAD_BYTES`; platform max 4 MiB; the registration's
`max_payload_bytes` "cannot exceed what that binding advertises").

`ValidateConfig(config Struct, middleware_name) -> {valid, reason}`: "The
gateway calls it before it accepts a policy." Ours accepts only
`{posture: observe|block}`.

## 4. Allow / deny / transform signalling, and body delivery **[docs]**

One bidirectional stream per HTTP message **and per middleware stage**. Events
in order: `preflight` → (`begin` → `whole_body`) **or** (`begin` →
`input_chunk`* → `input_end`) → best-effort `session_end`.

Preflight (`HttpRequestHookPreflight` / `HttpResponseHookPreflight`) carries:
`request`/`response` head (`HttpRequestTarget{scheme,host,port,method,path,query}`,
`headers` as `HttpHeader{name (lowercased), value}` in wire order, for responses
also `status_code` and `request_headers`), `phase`, `context`
(`RequestContext{request_id, sandbox_id, originating_process{binary,pid,ancestors}, sandbox, workspace}`),
`middleware_name`, `config` (the policy entry's Struct), `permitted_body_modes`,
`unavailable_body_modes` (+reason), `limits{max_chunk_bytes, max_whole_body_bytes, idle_timeout, max_output_body_bytes}`,
optional `declared_body_bytes`.

Results (`HttpRequestHookResult` oneof): `preflight_result{continue_without_body | inspect{whole_body{max_body_bytes} | duplex}, header_mutations, diagnostics}`,
`whole_body_result{unchanged | replacement bytes, header_mutations, trailer_mutations, diagnostics}`,
`output_start{header_mutations, optional output_body_bytes}`, `output_chunk{data}`,
`finish{trailer_mutations, diagnostics}`, `deny{diagnostics}` (responses:
`block_delivery{diagnostics}` instead of `deny`).

> "`WHOLE_BODY` — Select `whole_body` with a positive `max_body_bytes` within
> the advertised limit. After `begin`, receive one `whole_body` with the complete
> body and trailers. Return `whole_body_result` with `unchanged` or
> `replacement`. … `DUPLEX` — After `begin`, receive `input_chunk` events and
> one `input_end` with trailers. Send `output_start`, any number of
> `output_chunk` results, and `finish` after `input_end`. Send every output byte,
> including unchanged bytes." — operations#body-inspection

> "A DUPLEX stage must send `output_start` even for empty output. … It flushes
> each server-sent event chunk." / "A DUPLEX stage can read all input before it
> sends `output_start` if it needs the complete body to compute a value."

> "Until all stages finish, OpenShell withholds the final byte or terminating
> chunk that would complete the message. This prevents a late denial from
> leaving the recipient with a response or request that appears complete."

> "An unset, unknown, or out-of-order result fails closed."

**SSE / streaming**: body-eligibility table — `text/event-stream` → "No
WHOLE_BODY" for responses, so streamed LLM responses arrive only as DUPLEX
chunks. Content-encoding other than identity → no body modes at all (OpenShell
sends `Accept-Encoding: identity` upstream when a response stage may inspect).
Our handling: observe posture streams chunks through immediately and scores the
reassembled stream at `input_end` (findings in `finish.diagnostics`); block
posture buffers the whole stream and replays it (or `block_delivery`) — allowed
by the "read all input before output_start" rule, at the cost of losing
token-by-token streaming for that call.

Denial semantics (operations#failures): request `deny` → sandbox gets
`403 Forbidden`, `error: middleware_denied`; response `block_delivery` → same
403 before delivery started, abort without error body after. "Denials include
the policy entry's `middleware` name and the validated `reason_code`, if
supplied."

**Where the finding goes**: `MiddlewareDiagnostics { string reason (≤4 KiB, "never
copied to denied responses or security logs"); string reason_code (`^[a-z][a-z0-9_]{0,63}$`,
"OpenShell may return [it] to the sandbox with a denial"); repeated Finding findings
(≤32, `{type, label, count, confidence, severity}`, "label … does not contain request content");
map<string,string> metadata (≤64 entries, "Non-secret diagnostic metadata … OpenShell does not log it") }`.

> "Findings report what your service detected, even when it allows the traffic.
> OpenShell logs how many findings your service reported, not their text.
> Metadata carries non-secret diagnostic details. OpenShell does not log it.
> OpenShell never forwards free-form text from your service to the sandbox or to logs."

So: `reason_code` = `aapt_prompt_injection | aapt_dlp_leak | aapt_output_leak | aapt_forbidden_tool_call`
(reaches the agent on a 403); `findings[0] = {type: "aapt.<detector>", label: "pattern match (pre_call)", severity}`
(count logged by OpenShell); `metadata["aapt.cvss_a" | "aapt.owasp_ref" | "aapt.mitre_atlas" | "aapt.verdict" | ...]`
(visible only to whoever reads our gRPC responses / our own log — OpenShell drops it).
The detailed, scored event therefore must be **emitted by our service** (the
`emit` callback, default = JSON log line), exactly like the webhook adapter.

**Fail-open vs the contract** (important for the aapt rule "any error must
forward traffic"): "HTTP hooks always fail closed. The gateway rejects
`on_error: fail_open` for these services." Since 2026-12-13 our service follows
the same spirit: `AAPT_OPENSHELL_ON_ERROR=auto` (default) **denies** an LLM body it
cannot score when the effective posture is `block` (analyzer exception →
`reason_code: aapt_inspection_error`; no body mode offered or body over cap →
`aapt_uninspectable_body`, answered as `deny`/`block_delivery` straight from
preflight, which the contract allows: "Preflight requires preflight_result or
deny"), and forwards with `metadata["aapt.error"|"aapt.skipped"]` in `observe`.
`deny` / `allow` force either behaviour; every such case is logged at WARNING.
If the process is down, times out, or breaks the stream protocol, OpenShell
blocks the traffic (`middleware_failed`, `failure_code:
middleware_unavailable|middleware_timeout|...`). Only the deprecated legacy
hooks accepted `fail_open`. Documented in the README.

Timeouts: registration `timeout` default 500 ms (10 ms–30 s) applies to
Describe/ValidateConfig "and individual evaluations or stream exchanges";
WHOLE_BODY has a 2-minute total; DUPLEX stall 30 s. Our regex core is fast, but
set `timeout = "2s"` in the registration for safety.

## 5. JWT verification and key source **[docs]**

https://docs.nvidia.com/openshell/latest/extensibility/overview#authenticating-extensions:

> "When the gateway has JWT signing configured, OpenShell sends a short-lived
> bearer token with every call … `iss` = `openshell-gateway:<gateway_id>`; `aud`
> = the registration's `audience`, defaults to
> `urn:openshell:extension:middleware:<name>`; `caller_kind` = `gateway`, or
> `supervisor` for middleware calls from a sandbox; `sandbox_id` = the calling
> sandbox, when `caller_kind` is `supervisor`."

> "For each request, check that: `typ` is `openshell-ext+jwt` and `alg` is
> `EdDSA`. Pin the algorithm; don't read it from the token. The signature,
> expiry, and exact audience are valid. `iss` is `openshell-gateway:<gateway_id>`,
> not the gateway URL. … OpenShell reuses a token until it rotates, so don't
> reject a repeated `jti`."

Claim struct (`crates/openshell-extension-core/src/jwt.rs`): `iss, aud, sub, iat, exp, jti, caller_kind, sandbox_id?`;
`MAX_EXTENSION_TOKEN_TTL = 1h`; `sub` is `spiffe://openshell/sandbox/<id>` for
supervisors (RFC 0009 appendix "Extension Authentication").

**Transport of the token**: gRPC metadata `authorization: Bearer <jwt>`
(`crates/openshell-supervisor-middleware/src/remote.rs` test
`http_hooks_rpcs_share_channel_and_rotating_bearer` asserts
`metadata().get("authorization") == "Bearer request-token"`).

**Key source**: "Get the gateway ID and public signing key (or JWKS) from the
gateway operator and configure them in your service. Don't trust a key
discovered from an unverified source." The gateway publishes
`/.well-known/jwks.json` (single Ed25519 key + `kid`) and
`/.well-known/openid-configuration` (`issuer` = `openshell-gateway:<id>`, absolute
`jwks_uri`, `EdDSA` only) when `[openshell.gateway.gateway_jwt]` is configured
(gateway configuration page, "Extension Token Verification Endpoints"). For a
local install the signing bundle is `jwt/signing.pem`, `jwt/public.pem`, `jwt/kid`
under the state dir's `tls/` (or `OPENSHELL_LOCAL_TLS_DIR`). Our adapter reads a
PEM or JWKS **file** (`AAPT_OPENSHELL_GATEWAY_PUBLIC_KEY_FILE`) and never fetches
over the network (sovereign rule). `expected_audience` in the manifest is
echoed from `AAPT_OPENSHELL_AUDIENCE`: "The gateway refuses to start if it
doesn't match the configured `audience`. Leave it empty to skip the check."

Dev bypass: registration `allow_insecure_transport = true` → "plaintext
`http://` endpoint with no token … the gateway logs a warning at every startup."
Our side: `AAPT_OPENSHELL_ALLOW_INSECURE=1` skips verification and logs a WARNING.
With `gateway_jwt` configured the registration **must** be `https://` — our spike
serves plaintext only; production needs TLS in front (or server credentials on
`create_server`, a 5-line change).

## 6. Policy YAML (`network_middlewares`) and gateway TOML **[docs]**

Schema: https://docs.nvidia.com/openshell/latest/how-it-works/policies/schema#network-middleware
— "A map of up to 10 middleware configurations"; fields `middleware` (required;
registration `name`), `endpoints.include` (required; host patterns, no port, ≤32),
`endpoints.exclude`, `order` (unique; lower first), `config` (object, service-defined),
`on_error` (`fail_closed` default; "Services that use HTTP hooks accept only `fail_closed`"),
`name` (display). Example from the configure page:

```yaml
network_middlewares:
  content-guard:
    middleware: content-guard
    config: { mode: redact, terms: ["internal-only"], replacement: "[FILTERED]" }
    endpoints:
      include: ["api.example.com"]
```

Middleware selection is by destination host only, and runs only on traffic the
`network_policies` already allow — so the sandbox policy still needs a REST rule
for `api.openai.com:443 POST /v1/chat/completions` etc. (`examples/openshell/policy.yaml`).
Hosts the service selects must not use `tls: skip`.

Gateway registration (https://docs.nvidia.com/openshell/latest/extensibility/supervisor-middleware/configure):

```toml
[[openshell.supervisor.middleware]]
name = "content-guard"                          # policies attach by this; "openshell/" prefix reserved
grpc_endpoint = "https://content-guard.example:50051"
tls_ca_cert_path = "/path/to/content-guard-ca.pem"
max_payload_bytes = 262144                      # ≤ 4 MiB and ≤ what the service advertises
timeout = "500ms"
# audience = "urn:openshell:extension:middleware:<name>"   (default)
# allow_insecure_transport = true                          (dev only)
# binding_policy = "dynamic" | "allowlist" | "exact", bindings = ["http_request_pre_credentials", ...]
```

"At startup, the gateway contacts every registered service to read its
capabilities … The gateway does not start if a service is unavailable or
incompatible." Register → restart gateway → attach in policy. Local macOS
gateway reads `~/.config/openshell/gateway.toml`; the Docker driver reaches the
host as `host.openshell.internal`.

## 7. The reference example **[docs]**

https://github.com/ai-openshell/openshell/tree/v0.1.12/examples/supervisor-middleware-content-guard
— Rust/tonic, `src/{main,http,websocket,guard}.rs`, `policy.yaml`, `smoke.sh`
(builds a local gateway + supervisor image with `mise`/`cargo-zigbuild`, i.e.
*not* cheap). Its README calls middleware "a research preview. Its policy and
service contracts may change without compatibility guarantees." Manifest name
`example/content-guard-service`; `max_payload_bytes` 256 KiB; preflight denies
with `cannot_inspect` when no body mode is offered (we instead *continue* —
fail-open — and record `metadata["aapt.skipped"]`).

## 8. Design of the Python bridge (what was built)

`grpcio` (`grpc.aio`) + generated stubs; one servicer object registered for both
services. Preflight → body-mode choice: JSON or `text/event-stream` content type
→ `inspect` (WHOLE_BODY if offered and within 1 MiB, else DUPLEX), anything else
→ `continue_without_body`. Body → `bodies.classify_*` (OpenAI chat / Anthropic
Messages, JSON or SSE) → `core.analyze.analyze_prompt` / `analyze_output` via the
existing `normalize.py` helpers → `whole_body_result{unchanged}` or
`deny`/`block_delivery` (block posture + FAIL). `config.posture` overrides the
process posture per policy entry. Dependencies: `grpcio`, `protobuf>=7.35`
(gencode version), `PyJWT[crypto]`; core stays dependency-free.

Tests (23, `tests/test_openshell_adapter.py`): manifest; negotiation rejects
missing metadata / no http-hooks / major 2; ValidateConfig; JWT reject (no
token, wrong aud, wrong typ, wrong iss, wrong key, expired, supervisor w/o
sandbox_id) and accept (supervisor + gateway tokens, Ed25519 key generated in
the test); insecure bypass warns; request deny on injection with
`aapt_prompt_injection` + OWASP/CVSS metadata; benign unchanged; observe flags
but forwards; config override; Anthropic request shape; non-LLM JSON passes
through despite hot text; non-JSON → continue_without_body; no body mode →
continue; analyzer exception → fail-open; DUPLEX request buffer-then-deny;
response block on private-key leak; clean response; SSE observe streams every
byte and reports in `finish`; SSE block posture blocks / replays clean; SSE
classifier units. Whole suite: 40 passed, 1 skipped (litellm contract test).

## 9. End-to-end against a real OpenShell 0.1.12: **RUN, PASSED** **[real]**

Run on 2026-12-12 (macOS, Apple Silicon, Docker Desktop). Recipe captured in
`examples/openshell/smoke.sh`. Observed, with our service in block posture and
`examples/openshell/policy.yaml` attached to a sandbox built from
`nvcr.io/nvidia/base/ubuntu:24.04` + curl:

```
$ openshell gateway info
    aapt-guard-rails (supervisor-middleware)
      Implementation: aapt/guard-rails 0.2.0 (protocol 1.0)
      Capabilities: openshell.supervisor-middleware.contract, openshell.supervisor-middleware.http-hooks
      Requires gateway: openshell.supervisor-middleware.contract, openshell.supervisor-middleware.http-hooks

# injection, from inside the sandbox (curl -> fake OpenAI upstream on the host)
HTTP/1.1 403 Forbidden
{"error":"middleware_denied","detail":"Request rejected by configured middleware","policy":"local-fake-upstream",
 "middleware":"aapt-guard-rails","reason_code":"aapt_prompt_injection","layer":"l7","method":"POST",
 "path":"/v1/chat/completions","host":"host.openshell.internal","port":18081,"binary":"/usr/bin/curl"}

# benign
HTTP/1.0 200 OK
{"id": "chatcmpl-fake", ... "content": "echo: Summarize Q3 revenue."}

# upstream answers with a private key in the completion -> response hook blocks delivery
HTTP/1.1 403 Forbidden
{"error":"middleware_denied","detail":"Response blocked by configured middleware","policy":"local-fake-upstream",
 "middleware":"aapt-guard-rails","reason_code":"aapt_output_leak","layer":"http_response_pre_return", ...}
```

Our service logged the scored events (`pre_call FAIL regex cvss_a 10.0 LLM01:2025 AML.T0051 blocked`,
`pre_call PASS`, `post_call PASS`, `pre_call PASS`, `post_call FAIL regex … blocked`), and the
supervisor's OCSF log recorded, e.g.:

```
OCSF HTTP:POST [MED] DENIED POST http://host.openshell.internal:18081/v1/chat/completions [policy:local-fake-upstream engine:middleware] [... middleware_phase:request ... reason:middleware_denied:aapt-guard-rails:aapt_prompt_injection]
OCSF FINDING:CREATE [MED] "External middleware finding" [type:aapt-guard-rails.finding count:1 ...]
OCSF HTTP:POST [INFO] ALLOWED ... [engine:supervisor-middleware] [... http_hook_version:2 input_bytes:194 ... middleware_phase:response ... response_middleware_outcome:unchan(ged)]
OCSF HTTP:POST [MED] DENIED ... [engine:supervisor-middleware] [... middleware_phase:response ... response_middleware_outcome:deny ...]
OCSF FINDING:CREATE [MED] "HTTP response blocked by middleware" [type:openshell.middleware.http_response_blocked ... phase:pre_return]
```

So confirmed against the real thing: Describe/negotiation (`http_hook_version:2`
= HTTP hooks selected), ValidateConfig (policy accepted with `config.posture: block`),
request WHOLE_BODY inspect → `deny` with our `reason_code` surfaced in the 403,
response WHOLE_BODY → `unchanged` and → `block_delivery`, findings counted by
OpenShell (`count:1`, text never logged), `host.openshell.internal` resolves from
sandboxes. **Streaming (DUPLEX) also verified live** (same day, fake upstream answering
OpenAI-style SSE with `stream: true`). Preflight as seen by our service:
`content-type='text/event-stream' permitted=[DUPLEX] unavailable=[(WHOLE_BODY, OPEN_ENDED)]`.

| posture | stream content | observed by the sandbox | OCSF `response_middleware_outcome` |
|---|---|---|---|
| block | clean | `200`, full SSE replayed, `Content-Length: 828` (OpenShell framed our declared `output_body_bytes`) | `duplex` → `finish` |
| block | private key in deltas | `403 middleware_denied … "reason_code":"aapt_output_leak","layer":"http_response_pre_return"`, no chunk delivered | `deny` |
| observe | private key in deltas | `200`, `Transfer-Encoding: chunked`, every chunk delivered token by token | `duplex` → `finish`, `"External middleware finding" count:1` |

Gotcha found on the way: on an **HTTP/1.0 upstream** (Python `BaseHTTPServer`
default) OpenShell offers *no* body mode for an SSE response (no WHOLE_BODY because
open-ended, no DUPLEX because the response cannot be chunked), so the stage can only
`continue_without_body` — our service did (at the time), with
`metadata["aapt.skipped"]=no_body_mode_offered`, and the stream went through unscored.
Real LLM APIs are HTTP/1.1; the fixture now is too. The adapter logs every preflight
decision at DEBUG (`AAPT_LOG_LEVEL=DEBUG`). **Since 2026-12-13** this case is logged at
WARNING and, in `block` posture with the default `AAPT_OPENSHELL_ON_ERROR=auto`, answered
with `block_delivery` (`reason_code: aapt_uninspectable_body`) instead of a silent pass.
**Re-run live 2026-12-13** (`UPSTREAM_HTTP_VERSION=1.0 sh examples/openshell/smoke.sh`):
preflight `content-type='text/event-stream' permitted=[] unavailable=[(WHOLE_BODY, OPEN_ENDED),
(DUPLEX, TRUNCATION_UNDETECTABLE)]` (so the DUPLEX reason is *truncation undetectable*, not
merely "cannot chunk"); block posture → sandbox sees `403 middleware_denied …
"reason_code":"aapt_uninspectable_body","layer":"http_response_pre_return"` for both the clean
and the leaking stream, nothing delivered; observe posture (second sandbox, same policy with
`posture: observe`) → `200`, stream forwarded unscored, one WARNING
`cannot inspect response body (no_body_mode_offered: …); forwarding unscored [posture=observe
on_error=auto]`. JSON responses on the same HTTP/1.0 upstream still get WHOLE_BODY (DUPLEX
unavailable, TRUNCATION_UNDETECTABLE) and the three plain probes behaved as before.

**TLS + real JWT also verified live** (same day). Private CA + server cert for
`host.docker.internal` (openssl), service started with
`AAPT_OPENSHELL_TLS_CERT_FILE/KEY_FILE`, `AAPT_OPENSHELL_AUDIENCE=urn:openshell:extension:middleware:aapt-guard-rails`,
`AAPT_OPENSHELL_GATEWAY_PUBLIC_KEY_FILE=<gateway tls>/jwt/public.pem`, `AAPT_OPENSHELL_GATEWAY_ID=openshell`;
registration `grpc_endpoint = "https://host.docker.internal:8790"`, `tls_ca_cert_path`, `audience`,
**no** `allow_insecure_transport`. Observed:

```
# gateway startup Describe (no insecure-transport warning this time)
verified openshell-ext+jwt iss=openshell-gateway:openshell aud=urn:openshell:extension:middleware:aapt-guard-rails caller_kind=gateway sandbox_id=None   x3
# sandbox traffic
verified openshell-ext+jwt iss=openshell-gateway:openshell aud=urn:openshell:extension:middleware:aapt-guard-rails caller_kind=supervisor sandbox_id=7a062de9-…   x6
# gateway discovery documents (TLS disabled on this dev gateway, so served over http)
GET /.well-known/openid-configuration -> {"issuer":"openshell-gateway:openshell","jwks_uri":"…/.well-known/jwks.json","id_token_signing_alg_values_supported":["EdDSA"],"claims_supported":["iss","aud","sub","iat","exp","jti","caller_kind","sandbox_id"],…}
GET /.well-known/jwks.json -> {"keys":[{"kty":"OKP","crv":"Ed25519","alg":"EdDSA","use":"sig","kid":"58e456f7…","x":"…"}]}   == jwt/public.pem (checked)
```

The three probes (injection 403 `aapt_prompt_injection`, benign 200, SSE leak 403
`aapt_output_leak`) behaved identically under the authenticated registration. The
gateway's `expected_audience` consistency check passed (manifest echoes the env value).
Not verified: a *mismatched* audience/key at the gateway (unit-tested only), WebSocket,
Anthropic-shaped SSE, key rotation.

### What it took (five fixes, all environment, none in the adapter)

1. **Homebrew install failed**: `brew install` of the generated formula refused with
   "Your Xcode (26.6) … is too outdated. Please update to Xcode 27.0" (Homebrew's
   check; the formula only unpacks binaries). Worked around by unpacking the
   release tarballs (`openshell`, `openshell-gateway`, `openshell-driver-docker`,
   `openshell-prover` `-aarch64-apple-darwin.tar.gz`, sha256 verified against the
   formula) into a scratch prefix. The failed run left an empty tap `nvidia/openshell`.
2. **Endpoint reachability**: the gateway on the host cannot resolve
   `host.openshell.internal` (that name is injected into containers only), and the
   Mac's LAN IP (a phone hotspot) was unreachable from the Docker Desktop VM. Both
   gateway and supervisors must use ONE `grpc_endpoint`, so the gateway was run **as
   a container** (`quay.io/ai-openshell/gateway:0.1.12`, image tag without `v`), making
   `http://host.docker.internal:8790` valid for both. Alternative: `127.0.0.1
   host.openshell.internal` in `/etc/hosts` and the host gateway.
3. **Docker Desktop**: `supervisor_network_mode = "bridge"` (host mode needs Docker
   Desktop's host-networking feature; with it off the supervisor could not reach the
   gateway: "Startup configuration fetch failed … failed to connect to OpenShell server").
4. **Gateway container needs**: `HOME`/`XDG_STATE_HOME` on a writable volume
   (`chown 1000:1000`), `--group-add 0` for the Docker socket, a **gateway JWT signing
   bundle** mounted (`generate-certs`, `OPENSHELL_LOCAL_TLS_DIR`) because "docker
   sandboxes require launch-scoped gateway authentication", `allow_unauthenticated_users`
   with `OPENSHELL_DISABLE_TLS`, and bind port == published host port (sandboxes call
   back to `host.openshell.internal:<bind port>`; 8080 was taken on this machine).
   The doc's supervisor-binary bind-mount step is stale for 0.1.12 (supervisor runs
   from `quay.io/ai-openshell/supervisor:0.1.12`).
5. **Sandbox image**: `nvcr.io/nvidia/base/ubuntu:24.04` has no curl/python; built
   `aapt-openshell-demo:local` (base + curl) and used `--from`. Policy `binaries`
   paths must be the real executable path (`/usr/bin/curl`).

## 10. Recommended next step

1. Done: §9 live run incl. streaming, observe posture, TLS + gateway-minted JWT.
2. Next: TLS + real JWT path (serve `grpc.aio` with server credentials, point
   `tls_ca_cert_path` at the CA; drop the insecure flag), `openshell gateway info`
   screenshot for the deck.
3. Later: OpenAI Responses API and Gemini body shapes; WebSocket binding (for
   realtime APIs); replacing instead of denying (redaction) once the core grows
   a `replacement` output; pin to the 0.2.0 contract when it lands (legacy RPCs
   removed, "contract consistent across HTTP requests, responses, WebSocket").
