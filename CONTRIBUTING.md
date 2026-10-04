# Contributing

Thanks for helping secure AI agents. By contributing you agree to the Contributor License
Agreement (CLA) — required so the project can offer a dual-licensed commercial edition.

- Keep the core **deterministic and dependency-free**. Anything needing an LLM call
  belongs in the commercial engine, not here.
- New gateway? Add it under `src/aapt_guard_rails/adapters/<gateway>/` — normalize payloads,
  reuse `core.analyze`, map verdicts to the host's block mechanism.
- `pip install -e ".[dev,litellm]"` then `pytest`.
