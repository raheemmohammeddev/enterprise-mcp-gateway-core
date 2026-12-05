import asyncio

import httpx

from benchmarks.local_benchmark_apps import raw_mcp_app
from benchmarks.mock_backend import LocalMockBackend


def test_local_mock_backend_serves_jira_and_mcp_responses():
    with LocalMockBackend(port=0) as backend:
        jira = httpx.get(f"{backend.base_url}/rest/api/2/search", timeout=2)
        assert jira.status_code == 200
        assert jira.json()["issues"] == []

        initialized = httpx.post(
            f"{backend.base_url}/mcp",
            json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            timeout=2,
        )
        assert initialized.status_code == 200
        assert initialized.headers["mcp-session-id"] == "local-benchmark"

        tool_call = httpx.post(
            f"{backend.base_url}/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "read_query", "arguments": {}},
            },
            timeout=2,
        )
        assert tool_call.json()["result"]["structuredContent"]["success"] is True


def test_local_mock_backend_accepts_a_100_client_burst():
    async def run_burst(base_url: str) -> list[int]:
        limits = httpx.Limits(max_connections=100)
        async with httpx.AsyncClient(limits=limits, timeout=5) as client:
            responses = await asyncio.gather(
                *(
                    client.get(f"{base_url}/rest/api/2/search")
                    for _ in range(100)
                )
            )
        return [response.status_code for response in responses]

    with LocalMockBackend(port=0) as backend:
        statuses = asyncio.run(run_burst(backend.base_url))
        assert statuses == [200] * 100


def test_raw_mcp_baseline_forwards_jira_and_sql_calls(monkeypatch):
    async def run(base_url: str) -> list[dict]:
        monkeypatch.setenv("JIRA_BASE_URL", base_url)
        monkeypatch.setenv("TERADATA_MCP_URL", f"{base_url}/mcp")
        transport = httpx.ASGITransport(app=raw_mcp_app())
        async with httpx.AsyncClient(transport=transport, base_url="http://raw") as client:
            responses = []
            for name, arguments in (
                ("get_jira_issues", {"jql": "project = PROJ", "max_results": 1}),
                ("teradata_read_query", {"sql": "SELECT 1", "row_limit": 1}),
            ):
                response = await client.post(
                    "/mcp",
                    json={
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {"name": name, "arguments": arguments},
                    },
                )
                responses.append(response.json())
            return responses

    with LocalMockBackend(port=0) as backend:
        jira_result, sql_result = asyncio.run(run(backend.base_url))

    assert jira_result["result"]["structuredContent"]["issues"] == []
    assert sql_result["result"]["structuredContent"]["success"] is True
