"""Small deterministic HTTP backend for local gateway evaluation."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _respond(self, status: int, body: dict[str, Any] | None = None) -> None:
        encoded = json.dumps(body or {}).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        if encoded:
            self.wfile.write(encoded)

    def do_GET(self) -> None:
        self._respond(200, {"issues": [], "total": 0, "maxResults": 1})

    def do_POST(self) -> None:
        try:
            length = int(self.headers.get("Content-Length", "0"))
            request = json.loads(self.rfile.read(length) or b"{}")
        except (ValueError, json.JSONDecodeError):
            self._respond(400, {"error": "invalid_json"})
            return

        method = request.get("method")
        request_id = request.get("id")
        if method == "notifications/initialized":
            self._respond(202)
        elif method == "initialize":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Mcp-Session-Id", "local-benchmark")
            body = json.dumps({
                "jsonrpc": "2.0",
                "id": request_id,
                "result": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "serverInfo": {"name": "local-benchmark", "version": "1"},
                },
            }).encode("utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif method == "tools/call":
            result = {
                "jsonrpc": "2.0",
                "id": request_id,
                "result": {
                    "structuredContent": {
                        "success": True,
                        "rows": [],
                        "row_count": 0,
                    },
                },
            }
            self._respond(200, result)
        else:
            self._respond(200, {
                "jsonrpc": "2.0",
                "id": request_id,
                "result": {},
            })


class _ThreadingHTTPServer(ThreadingHTTPServer):
    request_queue_size = 512


class LocalMockBackend:
    """Context-managed HTTP server that mimics Jira and MCP sidecar responses."""

    def __init__(self, host: str = "127.0.0.1", port: int = 8765) -> None:
        self.server = _ThreadingHTTPServer((host, port), _Handler)
        self.server.daemon_threads = True
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    @property
    def base_url(self) -> str:
        host, port = self.server.server_address
        return f"http://{host}:{port}"

    def __enter__(self) -> LocalMockBackend:
        self._thread.start()
        return self

    def __exit__(self, *_: object) -> None:
        self.server.shutdown()
        self.server.server_close()
        self._thread.join(timeout=2)
