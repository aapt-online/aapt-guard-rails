"""Run the webhook guardrail server (Portkey & any webhook-capable gateway):
    python -m aapt_guard_rails.adapters.webhook
Listens on HOST:PORT (default 127.0.0.1:8788); posture from AAPT_GUARDRAIL_POSTURE.
"""
import os


def main() -> None:
    import uvicorn
    from aapt_guard_rails.adapters.webhook.app import create_app
    uvicorn.run(create_app(), host=os.getenv("HOST", "127.0.0.1"),
                port=int(os.getenv("PORT", "8788")))


if __name__ == "__main__":
    main()
