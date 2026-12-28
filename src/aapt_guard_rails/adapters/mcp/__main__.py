"""Run the MCP guardrail proxy:  python -m aapt_guard_rails.adapters.mcp --upstream <url>"""
import argparse
import os

from aapt_guard_rails.adapters.mcp.proxy import create_proxy_app
from aapt_guard_rails.packs import starter_policy


def main() -> None:
    ap = argparse.ArgumentParser(description="aapt-guard-rails MCP guardrail proxy")
    ap.add_argument("--upstream", required=True, help="URL of the real MCP server to protect")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8787)
    ap.add_argument("--no-block-responses", action="store_true",
                    help="in block posture, flag failing tool responses but still forward them "
                         "(env: AAPT_MCP_BLOCK_RESPONSES=0)")
    args = ap.parse_args()

    import uvicorn
    posture = os.getenv("AAPT_GUARDRAIL_POSTURE", "observe")
    block_responses = not args.no_block_responses and os.getenv("AAPT_MCP_BLOCK_RESPONSES", "1") != "0"
    app = create_proxy_app(args.upstream, starter_policy("aapt-mcp", posture), block_responses=block_responses)
    uvicorn.run(app, host=args.host, port=args.port)


if __name__ == "__main__":
    main()
