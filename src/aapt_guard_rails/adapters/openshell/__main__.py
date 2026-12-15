"""Run aapt-guard-rails as an OpenShell supervisor middleware (gRPC):
    python -m aapt_guard_rails.adapters.openshell
Listens on HOST:PORT (default 127.0.0.1:8790; use 0.0.0.0 so sandboxes can reach it
via host.openshell.internal). Posture from AAPT_GUARDRAIL_POSTURE; auth from
AAPT_OPENSHELL_AUDIENCE / AAPT_OPENSHELL_GATEWAY_PUBLIC_KEY_FILE / AAPT_OPENSHELL_GATEWAY_ID,
or AAPT_OPENSHELL_ALLOW_INSECURE=1 for a plaintext dev registration. TLS serving from
AAPT_OPENSHELL_TLS_CERT_FILE / AAPT_OPENSHELL_TLS_KEY_FILE (PEM). What to do with an
LLM body that cannot be scored: AAPT_OPENSHELL_ON_ERROR=auto (deny in block posture,
forward in observe; default) | deny | allow.
"""
import asyncio
import logging
import os


async def _serve() -> None:
    from aapt_guard_rails.adapters.openshell.server import create_server, tls_credentials_from_env
    address = f"{os.getenv('HOST', '127.0.0.1')}:{os.getenv('PORT', '8790')}"
    tls = tls_credentials_from_env()
    server, port = create_server(address=address, tls=tls)
    await server.start()
    logging.getLogger("aapt_guard_rails.openshell").info(
        "serving OpenShell supervisor middleware (%s gRPC) on %s", "TLS" if tls else "plaintext", address)
    await server.wait_for_termination()


def main() -> None:
    logging.basicConfig(level=os.getenv("AAPT_LOG_LEVEL", "INFO"),
                        format="%(asctime)s %(levelname)s %(name)s %(message)s")
    asyncio.run(_serve())


if __name__ == "__main__":
    main()
