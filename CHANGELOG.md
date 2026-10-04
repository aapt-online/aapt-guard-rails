# Changelog

All notable changes to `aapt-guard-rails` are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/), and this
project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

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
