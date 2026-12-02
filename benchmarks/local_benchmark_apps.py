"""Benchmark-only ASGI factories for a raw MCP baseline and local registry."""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path
from typing import Any

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from benchmarks.local_registry import LocalRegistryClient

_SRC_ROOT = str(Path(__file__).resolve().parents[1] / "src")
if _SRC_ROOT not in sys.path:
    sys.path.insert(0, _SRC_ROOT)


def gateway_app() -> Starlette:
    """Create the normal gateway with seeded, process-local registry records."""
    import gateway.config.db as db_module
    from gateway.app import create_app

    client = LocalRegistryClient()
    db_name = os.getenv("DOCDB_DATABASE", "ENTERPRISE_MCP_GATEWAY")
    db_module._client = client
    db_module._db = client[db_name]
    return create_app()


async def _raw_health(request: Request) -> JSONResponse:
    try:
        payload = await request.json()
    except (ValueError, json.JSONDecodeError):
        return JSONResponse(
            {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}},
            status_code=400,
        )
    request_id = payload.get("id") if isinstance(payload, dict) else None
    method = payload.get("method") if isinstance(payload, dict) else None
    if method != "tools/call":
        return JSONResponse({"jsonrpc": "2.0", "id": request_id, "result": {}})
    params = payload.get("params") or {}
    result: dict[str, Any] = {
        "status": "healthy",
        "service": "raw-mcp-baseline",
        "timestamp": time.time(),
    }
    if params.get("name") != "health_status":
        return JSONResponse({
            "jsonrpc": "2.0",
            "id": request_id,
            "error": {"code": -32601, "message": "Unknown tool"},
        })
    return JSONResponse({
        "jsonrpc": "2.0",
        "id": request_id,
        "result": {
            "structuredContent": result,
            "content": [{"type": "text", "text": json.dumps(result)}],
            "isError": False,
        },
    })


def raw_mcp_app() -> Starlette:
    """Return a bare, unprotected MCP-compatible health tool endpoint."""
    return Starlette(
        routes=[
            Route("/health", lambda _: JSONResponse({"status": "healthy"}), methods=["GET"]),
            Route("/mcp/", _raw_health, methods=["POST"]),
            Route("/mcp", _raw_health, methods=["POST"]),
        ]
    )
