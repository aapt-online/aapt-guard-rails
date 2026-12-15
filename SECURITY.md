# Security Policy

Report vulnerabilities privately to **security@aapt.online**. Do not open a public issue
for a security report. We aim to acknowledge within 3 business days.

This project is defensive security software. Detector configs (signature packs) are data,
not instructions — treat any pattern you load from an untrusted source accordingly.

## Behaviour on error

The LiteLLM, MCP and webhook adapters fail **open**: an internal error forwards the traffic and
records the error in the event, so a guardrail bug never takes down a gateway. The OpenShell
adapter is different because OpenShell HTTP-hook stages are fail-closed by contract: with the
default `AAPT_OPENSHELL_ON_ERROR=auto`, an LLM body that cannot be scored is **denied** in `block`
posture and forwarded in `observe`; `deny` and `allow` force either behaviour. Every such case is
logged at WARNING with the cause. Prompt and completion text is never written to logs or to
OpenShell diagnostics; only detector names, scores and reason codes are.

`AAPT_OPENSHELL_ALLOW_INSECURE=1` disables bearer-token verification and is for local development
only. Production registrations must use TLS and the gateway's JWT public key.
