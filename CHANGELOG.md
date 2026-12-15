# Changelog

All notable changes to `aapt-guard-rails` are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/), and this
project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.3.0] - 2026-12-16
Tested against OpenShell 0.1.12 (gateway, Docker driver, streaming and authenticated registration).
### Added
- `adapters/openshell` — OpenShell supervisor middleware (`[openshell]` extra): a gRPC
  service implementing `SupervisorMiddleware` + `HttpHooks` (OpenShell v0.1.12 contract,
  protos vendored) that scores OpenAI/Anthropic request and response bodies (JSON + SSE)
  of sandboxed agents before credential injection; EdDSA `openshell-ext+jwt` verification;
  per-policy `config.posture`; TLS serving via `AAPT_OPENSHELL_TLS_*`; `examples/openshell/`
  (policy, gateway TOML, fake upstream, smoke script). Verified end-to-end against OpenShell 0.1.12
  incl. streaming and the authenticated (TLS + gateway JWT) registration.
- `AAPT_OPENSHELL_ON_ERROR=auto|allow|deny` (OpenShell adapter only): what to do with an LLM body
  that cannot be scored. `auto` (default) denies in `block` posture (`reason_code`
  `aapt_inspection_error` / `aapt_uninspectable_body`, the latter answered at preflight) and
  forwards in `observe`; such cases are logged at WARNING. Matches OpenShell's fail-closed
  HTTP-hook contract; the LiteLLM, MCP and webhook adapters keep failing open. Verified live
  against 0.1.12 with an HTTP/1.0 upstream (`UPSTREAM_HTTP_VERSION=1.0 examples/openshell/smoke.sh`).

## [0.2.0] - 2026-11-17
### Added
- `adapters/mcp` — transparent MCP proxy guardrail (`[mcp]` extra). Inspects every
  `tools/call`; blocks forbidden tool calls inline (JSON-RPC error) or flags + forwards.
- `adapters/webhook` — Portkey "Bring Your Own Guardrails" webhook server (`[webhook]`
  extra); generic to any gateway that calls an external guardrail endpoint.
- Optional extras: `[mcp]`, `[webhook]`.

## [0.1.0] - 2026-10-03
### Added
- First public release: an OWASP-mapped, CVSS-scored AI-security guardrail for
  LLM gateways, with **LiteLLM** as the first adapter.
- Dependency-free `core`: deterministic detectors (regex / keyword / tool-audit),
  CVSS-A scoring, OWASP-LLM + MITRE-ATLAS tagging, `GuardrailPolicy` / `GuardrailEvent`.
- `adapters/litellm`: a `CustomGuardrail` implementation with `pre_call` and
  `post_call` hooks, `observe` / `block` postures, and fail-open on error.
  Verified against litellm 1.100.1; a block returns HTTP 400.
- `packs`: a thin, high-precision OWASP-LLM starter signature pack (3 injection +
  3 DLP patterns). Breadth and tuning live in the commercial pack feed.
- Example LiteLLM proxy config, tests (deterministic core + a real-litellm
  contract test), and CI.
