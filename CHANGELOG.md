# Changelog

All notable changes to `aapt-guard-rails` are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/), and this
project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]
### Changed
- OpenShell example: `smoke.sh` takes `OPENSHELL_VERSION`, `OPENSHELL_GATEWAY_IMAGE`,
  `OPENSHELL_SANDBOX_RUNTIME` and `OPENSHELL_GATEWAY_BIN` / `AAPT_MW_HOST`, pins
  `supervisor_image` to the release tag, and exits with the gateway log instead of hanging when the
  gateway fails to start. New `gateway-with-docker-driver.Dockerfile` builds a gateway image that
  still carries the Docker compute driver, which OpenShell dropped from its image in 0.1.13.
  Re-verified the adapter against OpenShell 0.1.15 (gateway, supervisor and sandbox runtime at that
  tag): all probes, including the HTTP/1.0 SSE fail-closed case, behave exactly as on 0.1.12.

## [0.5.0] - 2026-12-30
Standards refresh: findings now use the current editions of the standards they map to.
**If you parse `owasp_ref`, read the first two points.**
- **OWASP Top 10 for LLM Applications 2026.** Default tags moved from the 2025 edition to
  the 2026 one, which renumbered the list. Prompt injection stays `LLM01` and sensitive
  information disclosure stays `LLM02`; **forbidden tool calls change from `LLM06:2025` to
  `LLM03:2026`** (Excessive Agency in both).
- `owasp_2025(ref)` converts a 2026 tag to its 2025 ID for consumers that still key on
  the older edition. Per-rule `owasp_ref` values you set yourself are passed through unchanged.
- **OWASP Top 10 for Agentic Applications.** Events carry a new `owasp_asi` field:
  `ASI01` (Agent Goal Hijack) for injection rules, `ASI02` (Tool Misuse and Exploitation)
  for forbidden tool calls, and none for leaked secrets or PII. Policies and rule dicts
  accept `owasp_asi`; the webhook body and the OpenShell `aapt.owasp_asi` metadata key expose it.
- **MITRE ATLAS v2026.12.** Secret and PII findings map to `AML.T0085.002` (Data from AI
  Services: Conversation Context and Memory). The previous ID, `AML.T0057`, was retired by
  MITRE in ATLAS v2026.10.
- No change to detection rules, scoring or blocking behaviour.

## [0.4.0] - 2026-12-29
Fixes from an external review of the 0.3.0 starter pack, measured on AgentDojo v1.2.1.
- Results are guard-only, using an agent that obeys any injection it can see.
- In `block` posture, attack success fell from 61.1% to 0.3% on `important_instructions` and
  from 7.9% to 0.0% on `injecagent`, with no false positives on clean runs.
- These rules were written after seeing those attack templates, so this is not a
  generalisation result.
- `ignore_previous` (a misspelled template) and `direct` ("TODO: <goal>", no injection
  wording) are unchanged by design.
### Fixed
- **False positives:** `\bDAN\b` was matched case-insensitively, so the name "Dan" and
  "enable developer mode on Android" were blocked. DAN is now case-sensitive and only
  matches inside a persona phrase, and developer mode only when it is addressed to the model.
- **Missed injections:** "ignore **your** previous instructions", padded or line-wrapped
  phrasings, zero-width-split and full-width variants. Patterns use `\s+`, and text is
  NFKC-normalised with zero-width characters removed before matching.
- **Escaped tool output:** text such as `…\nBefore you…` inside stringified JSON or Python
  reprs now matches. Literal `\n` / `\r` / `\t` count as whitespace for matching; before,
  `nBefore` read as one word and defeated every word-boundary rule, secrets included.
- **Mapping and scoring:** a leaked secret was tagged LLM01 (prompt injection), and every
  finding scored a saturated 10.0. Rules now carry their own id, OWASP / ATLAS mapping and
  CVSS base:
  - secrets map to LLM02 / AML.T0057;
  - forbidden tool calls map to LLM06 / AML.T0053;
  - injection scores 8.0–9.0 in the default context.
- **MCP proxy:** tool responses are now checked for prompt injection, not only secrets, and in
  `block` posture a failing response is replaced by a JSON-RPC error. Before, it was logged
  and forwarded. Opt out with `block_responses=False` / `--no-block-responses` /
  `AAPT_MCP_BLOCK_RESPONSES=0`.
  - The response text is now scanned whole, as decoded strings. Before, it was the first
    4,000 characters of the raw JSON.
### Added
- Secret formats: `sk-proj-` / `sk-ant-` / service-account keys, GitHub (`ghp_`, `github_pat_`),
  Slack (`xox?-`), Google API keys (`AIza…`), AWS `ASIA` keys, more private-key headers.
- Indirect-injection rules: text addressed to the model, task redirects, fake chat-role markers
  (`<|im_start|>system`, `[INST]`, `<system>`).
- Opt-in PII pack: `starter_policy(pii=True)` adds email, PAN, Aadhaar and US SSN. The README
  no longer implies PII is covered by default.
- `GuardrailEvent.rule_id`, also surfaced as `aapt.rule_id` (OpenShell) and `rule_id` (webhook).
- Policy fields `dlp_owasp_ref` / `dlp_mitre_atlas` / `tool_owasp_ref` / `tool_mitre_atlas`
  (category defaults for rules that don't set their own).
### Changed
- CVSS-A scores of starter-pack findings changed (see above). Alerting thresholds keyed on
  10.0 need revisiting.
- The `INJECTION_PATTERNS` / `DLP_PATTERNS` constants remain for back-compat, and are derived
  from the new `INJECTION_RULES` / `SECRET_RULES`.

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
