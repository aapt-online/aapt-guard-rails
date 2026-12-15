"""Tiny OpenAI-compatible upstream for the OpenShell smoke test (no vendor key needed).

    python examples/openshell/fake_upstream.py            # 0.0.0.0:18081

Answers POST /v1/chat/completions with a chat.completion JSON that echoes the
last user message. If the prompt contains "leak", the reply embeds a fake
private-key header so the *response* hook can be exercised too. With
`"stream": true` it answers as OpenAI-style SSE (`data: {chunk}` ... `data: [DONE]`)
so the DUPLEX / streaming path of the middleware can be exercised.
"""
import time
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer


class Handler(BaseHTTPRequestHandler):
    # like real LLM APIs; UPSTREAM_HTTP_VERSION=1.0 reproduces the case where OpenShell offers no
    # body mode for SSE (block posture then denies with aapt_uninspectable_body).
    protocol_version = "HTTP/" + os.getenv("UPSTREAM_HTTP_VERSION", "1.1")

    def do_POST(self):
        n = int(self.headers.get("content-length") or 0)
        body = json.loads(self.rfile.read(n) or b"{}")
        last = ""
        for m in body.get("messages", []):
            if isinstance(m, dict) and m.get("role") == "user":
                last = str(m.get("content", ""))
        reply = f"echo: {last}"
        if "leak" in last.lower():
            reply += "\n-----BEGIN RSA PRIVATE KEY-----\nMIIEfake..."
        if body.get("stream"):
            self.send_response(200)
            self.send_header("content-type", "text/event-stream")
            self.send_header("cache-control", "no-cache")
            self.send_header("connection", "close")       # close-delimited stream; OpenShell re-frames it
            self.end_headers()
            words = reply.split(" ")
            for i, w in enumerate(words):
                chunk = {"id": "chatcmpl-fake", "object": "chat.completion.chunk", "model": body.get("model", "fake"),
                         "choices": [{"index": 0, "delta": {"content": (" " if i else "") + w}, "finish_reason": None}]}
                self.wfile.write(f"data: {json.dumps(chunk)}\n\n".encode())
                self.wfile.flush()
                time.sleep(0.05)
            self.wfile.write(b"data: [DONE]\n\n")
            self.wfile.flush()
            self.close_connection = True
            return
        out = json.dumps({"id": "chatcmpl-fake", "object": "chat.completion", "model": body.get("model", "fake"),
                          "choices": [{"index": 0, "message": {"role": "assistant", "content": reply},
                                       "finish_reason": "stop"}]}).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def log_message(self, fmt, *args):
        print("[fake-upstream]", fmt % args, flush=True)


if __name__ == "__main__":
    port = int(os.getenv("PORT", "18081"))
    print(f"fake OpenAI upstream on 0.0.0.0:{port}", flush=True)
    HTTPServer(("0.0.0.0", port), Handler).serve_forever()
