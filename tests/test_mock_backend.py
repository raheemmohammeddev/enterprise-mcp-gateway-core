import asyncio

import httpx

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
