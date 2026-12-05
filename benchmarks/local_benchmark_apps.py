"""Benchmark-only ASGI factories for a raw MCP baseline and local registry."""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path
from typing import Any

import httpx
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


async def _raw_tool_call(request: Request) -> JSONResponse:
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
    tool_name = params.get("name")
    arguments = params.get("arguments") or {}
    if tool_name == "health_status":
        result: dict[str, Any] = {
            "status": "healthy",
            "service": "raw-mcp-baseline",
            "timestamp": time.time(),
        }
    elif tool_name == "get_jira_issues":
        backend_url = os.getenv("JIRA_BASE_URL", "").rstrip("/")
        if not backend_url:
            return _raw_error(request_id, "JIRA_BASE_URL is required for raw Jira calls.")
        async with httpx.AsyncClient(timeout=10) as client:
            response = await client.get(
                f"{backend_url}/rest/api/2/search",
                params={
                    "jql": arguments.get("jql", ""),
                    "maxResults": arguments.get("max_results", 20),
                },
            )
            response.raise_for_status()
            result = response.json()
    elif tool_name == "teradata_read_query":
        backend_url = os.getenv("TERADATA_MCP_URL", "")
        if not backend_url:
            return _raw_error(request_id, "TERADATA_MCP_URL is required for raw SQL calls.")
        async with httpx.AsyncClient(timeout=10) as client:
            response = await client.post(
                backend_url,
                json={
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "method": "tools/call",
                    "params": {
                        "name": "base_readQuery",
                        "arguments": {
                            "sql": arguments.get("sql", ""),
                            "rowLimit": arguments.get("row_limit", 1000),
                        },
                    },
                },
                headers={"accept": "application/json, text/event-stream"},
            )
            response.raise_for_status()
            backend_payload = response.json()
            result = backend_payload.get("result", {}).get("structuredContent", {})
    else:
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


def _raw_error(request_id: Any, message: str) -> JSONResponse:
    return JSONResponse({
        "jsonrpc": "2.0",
        "id": request_id,
        "result": {
            "structuredContent": {"error": "backend_unavailable", "message": message},
            "content": [{"type": "text", "text": message}],
            "isError": True,
        },
    })


def raw_mcp_app() -> Starlette:
    """Return a bare MCP endpoint for health, Jira, and SQL baseline calls."""
    return Starlette(
        routes=[
            Route("/health", lambda _: JSONResponse({"status": "healthy"}), methods=["GET"]),
            Route("/mcp/", _raw_tool_call, methods=["POST"]),
            Route("/mcp", _raw_tool_call, methods=["POST"]),
        ]
    )
