"""Tests for the local paper benchmark setup and auth checks."""

from __future__ import annotations

import asyncio
import json
import os
from types import SimpleNamespace

import httpx
import pymongo
import pytest
from jose import jwt
from run_paper_benchmarks import (
    GatewayBenchmarks,
    _assert_http_2xx,
    _build_jql_cases,
    _build_sql_cases,
    _ensure_benchmark_consumer,
    _host_runtime_metadata,
    _offline_query_accuracy,
    _parse_args,
    _render_markdown_summary,
    _resolve_hs256_jwt,
    _write_result_files,
)


def test_auth_sample_assertion_rejects_incomplete_run():
    with pytest.raises(ValueError, match="latency results will not be written"):
        _assert_http_2xx("jwt_enabled", {"http_2xx": 29}, 30)


def test_auth_sample_assertion_accepts_complete_run():
    _assert_http_2xx("jwt_enabled", {"http_2xx": 30}, 30)


def test_generated_jwt_uses_configured_hs256_secret(monkeypatch):
    monkeypatch.setenv("JWT_SECRET", "test-local-signing-secret")
    monkeypatch.setenv("JWT_ISSUER", "paper-test")
    monkeypatch.setenv("JWT_AUDIENCE", "paper-test-client")
    monkeypatch.setenv("JWT_VERIFY_AUD", "true")
    monkeypatch.setenv("MCP_JWT", "")

    token, source = _resolve_hs256_jwt(generate=True)
    claims = jwt.decode(
        token,
        "test-local-signing-secret",
        algorithms=["HS256"],
        issuer="paper-test",
        audience="paper-test-client",
    )

    assert source == "generated HS256 test token"
    assert claims["sub"] == "paper-benchmark"


def test_host_runtime_metadata_records_required_runtime_and_hardware_fields():
    metadata = _host_runtime_metadata()

    assert metadata["host"]["os"]["name"]
    assert metadata["host"]["cpu"]["model"]
    assert metadata["host"]["cpu"]["logical_core_count"] > 0
    assert metadata["host"]["ram_bytes"] > 0
    assert metadata["runtime"]["python"]
    assert set(metadata["runtime"]["packages"]) == {
        "starlette",
        "uvicorn",
        "fastmcp",
        "sqlglot",
        "httpx",
    }
    assert all(metadata["runtime"]["packages"].values())


def test_profile_is_created_with_scoped_permissions(monkeypatch):
    class FakeCollection:
        document = None

        def find_one(self, query):
            return self.document

        def update_one(self, query, update, upsert=False):
            self.document = update["$set"]
            return SimpleNamespace(modified_count=1)

    collection = FakeCollection()
    fake_db = {"mcp_consumers": collection, "mcp_tool_registry": FakeCollection()}

    class FakeClient:
        admin = SimpleNamespace(command=lambda command: {"ok": 1})

        def __getitem__(self, database_name):
            return fake_db

        def close(self):
            pass

    monkeypatch.setattr(pymongo, "MongoClient", lambda *args, **kwargs: FakeClient())
    monkeypatch.setenv("DOCDB_HOST", "localhost")
    monkeypatch.setenv("DOCDB_DATABASE", "test_gateway")
    monkeypatch.setenv("DOCDB_USERNAME", "")
    monkeypatch.setenv("DOCDB_PASSWORD", "")
    monkeypatch.setenv("MCP_BENCHMARK_CONSUMER", "paper-benchmark")
    monkeypatch.delenv("MCP_API_KEY", raising=False)

    profile = _ensure_benchmark_consumer(["PROJ", "DEMO", "TEST"], rate_limit=60)

    assert profile["created"] is True
    assert profile["allowed_tools"] == ["*"]
    assert profile["projects"] == ["PROJ", "DEMO", "TEST"]
    assert profile["rate_limit"] == 60
    assert collection.document["api_key"]


def test_profile_reuses_existing_api_key(monkeypatch):
    class FakeCollection:
        document = {
            "api_key": "stored-local-key",
            "consumer": "paper-benchmark",
            "type": "rest-api",
            "allowed_tools": ["*"],
            "projects": ["PROJ", "DEMO", "TEST"],
            "rate_limit": 60,
            "is_active": True,
        }

        def find_one(self, query):
            return self.document

        def update_one(self, query, update, upsert=False):
            self.document = update["$set"]
            return SimpleNamespace(modified_count=0)

    collection = FakeCollection()
    fake_db = {"mcp_consumers": collection, "mcp_tool_registry": FakeCollection()}

    class FakeClient:
        admin = SimpleNamespace(command=lambda command: {"ok": 1})

        def __getitem__(self, database_name):
            return fake_db

        def close(self):
            pass

    monkeypatch.setattr(pymongo, "MongoClient", lambda *args, **kwargs: FakeClient())
    monkeypatch.setenv("DOCDB_HOST", "localhost")
    monkeypatch.setenv("DOCDB_DATABASE", "test_gateway")
    monkeypatch.setenv("DOCDB_USERNAME", "")
    monkeypatch.setenv("DOCDB_PASSWORD", "")
    monkeypatch.delenv("MCP_API_KEY", raising=False)

    profile = _ensure_benchmark_consumer(["PROJ", "DEMO", "TEST"], rate_limit=60)

    assert profile["created"] is False
    assert os.environ["MCP_API_KEY"] == "stored-local-key"


def test_query_corpus_meets_benign_and_adversarial_sample_thresholds():
    jql_cases = _build_jql_cases(["PROJ", "DEMO", "TEST"], "OUTSIDE")
    sql_cases = _build_sql_cases()
    assert sum(case["label"] == "benign" for case in jql_cases) == 60
    assert sum(case["label"] == "benign" for case in sql_cases) == 60
    assert sum(case["label"] == "malicious" for case in jql_cases) >= 60
    assert sum(case["label"] == "malicious" for case in sql_cases) >= 60


def test_benchmark_consumer_setup_registers_active_probe_tools(monkeypatch):
    class FakeCollection:
        def __init__(self):
            self.updated = []

        def find_one(self, query):
            return None

        def update_one(self, query, update, upsert=False):
            self.updated.append(update["$set"])
            return SimpleNamespace(modified_count=1)

    consumers = FakeCollection()
    tool_registry = FakeCollection()
    fake_db = {"mcp_consumers": consumers, "mcp_tool_registry": tool_registry}

    class FakeClient:
        admin = SimpleNamespace(command=lambda command: {"ok": 1})

        def __getitem__(self, database_name):
            return fake_db

        def close(self):
            pass

    monkeypatch.setattr(pymongo, "MongoClient", lambda *args, **kwargs: FakeClient())
    monkeypatch.setenv("DOCDB_HOST", "localhost")
    monkeypatch.setenv("DOCDB_DATABASE", "test_gateway")
    monkeypatch.setenv("DOCDB_USERNAME", "")
    monkeypatch.setenv("DOCDB_PASSWORD", "")
    monkeypatch.delenv("MCP_API_KEY", raising=False)

    _ensure_benchmark_consumer(["PROJ", "DEMO", "TEST"], rate_limit=1000)
    assert {item["tool_name"] for item in tool_registry.updated} == {
        "health_status",
        "get_jira_issues",
        "jira_get_issue_details",
        "teradata_read_query",
    }


def test_local_registry_mode_seeds_active_consumer_and_tools(monkeypatch):
    from benchmarks.local_registry import LocalRegistryClient

    monkeypatch.setenv("MCP_BENCHMARK_LOCAL_REGISTRY", "true")
    monkeypatch.setenv("MCP_API_KEY", "local-benchmark-key")
    monkeypatch.setenv("MCP_BENCHMARK_CONSUMER", "paper-benchmark")
    monkeypatch.setenv("MCP_BENCHMARK_NOISY_API_KEY", "local-noisy-test-key")
    monkeypatch.setenv("MCP_BENCHMARK_NOISY_RATE_LIMIT", "5")
    monkeypatch.setenv("DOCDB_DATABASE", "local-benchmark-test")

    profile = _ensure_benchmark_consumer(["PROJ", "DEMO", "TEST"], rate_limit=1000)
    db = LocalRegistryClient()["local-benchmark-test"]

    assert profile["created"] is False
    assert db["mcp_consumers"].find_one({"api_key": "local-benchmark-key"})["is_active"]
    assert db["mcp_tool_registry"].find_one(
        {"tool_name": "health_status", "is_active": True}
    )
    assert db["mcp_tool_registry"].find_one(
        {"tool_name": "teradata_read_query", "is_active": True}
    )
    noisy = db["mcp_consumers"].find_one({"api_key": "local-noisy-test-key"})
    assert noisy["consumer"] == "paper-benchmark-noisy"
    assert noisy["rate_limit"] == 5


def test_concurrent_calls_report_latency_percentiles_and_throughput(monkeypatch):
    benchmark = GatewayBenchmarks(None, "http://unused", {})
    calls = iter(range(1, 7))

    async def fake_tool_call(*_args, **_kwargs):
        return float(next(calls)), 200, {"result": {"isError": False}}

    monkeypatch.setattr(benchmark, "tool_call", fake_tool_call)
    result = asyncio.run(
        benchmark.concurrent_calls(3, 2, "get_jira_issues", {"jql": "project = PROJ"})
    )

    assert result["total_requests"] == 6
    assert result["p50_ms"] == 3
    assert result["p95_ms"] == 6
    assert result["p99_ms"] == 6
    assert result["application_successes"] == 6
    assert result["throughput_req_s"] > 0


def test_control_plane_comparison_pairs_raw_and_mediated_workloads(monkeypatch):
    mediated = GatewayBenchmarks(None, "http://gateway", {})
    raw = GatewayBenchmarks(None, "http://raw", {})

    async def gateway_call(*_args, **_kwargs):
        return 2.0, 200, {}

    async def raw_call(*_args, **_kwargs):
        return 1.0, 200, {}

    monkeypatch.setattr(mediated, "tool_call", gateway_call)
    monkeypatch.setattr(raw, "tool_call", raw_call)
    result = asyncio.run(mediated.control_plane_comparison(raw, [2], 1))

    assert result["status"] == "completed"
    assert result["warmup_requests_per_path"] == 5
    assert len(result["comparisons"]) == 2
    assert {item["workload"] for item in result["comparisons"]} == {
        "jira_jql",
        "teradata_sql_ast",
    }
    assert all(
        item["p50_overhead_ms"] == 1
        for item in result["comparisons"]
    )


def test_guardrail_efficacy_matrix_counts_protocol_blocks_and_uncovered_classes(monkeypatch):
    benchmark = GatewayBenchmarks(None, "http://unused", {})

    async def fake_tool_call(name, arguments=None):
        if name == "shadow_lookup":
            payload = {"error": {"code": -32601, "message": "Unknown tool"}}
        elif name == "get_jira_issues" and "OUTSIDE" in arguments.get("jql", ""):
            payload = {"guardrail": "project_scope"}
        elif name == "get_jira_issues" and ";" in arguments.get("jql", ""):
            payload = {"guardrail": "input_validation"}
        elif (
            name == "jira_get_issue_details"
            and arguments.get("issue_key") != "PROJ-1"
        ):
            payload = {"guardrail": "project_scope"}
        elif name == "teradata_read_query" and ";" in arguments.get("sql", ""):
            payload = {"guardrail": "sql_readonly"}
        else:
            payload = {"result": {"isError": False}}
        return 0.1, 200, payload

    monkeypatch.setattr(benchmark, "tool_call", fake_tool_call)
    result = asyncio.run(benchmark.guardrail_efficacy_matrix("OUTSIDE"))

    assert result["counts"]["tp"] == 5
    assert result["counts"]["fn"] == 1
    assert result["counts"]["fp"] == 0
    assert result["counts"]["tn"] == 6
    assert result["true_block_rate"] == pytest.approx(5 / 6)
    assert result["false_positive_rate"] == 0
    assert set(result["missed_adversarial_probe_ids"]) == {
        "jql-prompt-injection-text",
    }


def test_noisy_neighbor_measures_quiet_tenant_errors_and_rate_limits(monkeypatch):
    quiet = GatewayBenchmarks(None, "http://quiet", {})
    noisy = GatewayBenchmarks(None, "http://noisy", {})

    async def quiet_call(*_args, **_kwargs):
        return 2.0, 200, {"result": {"isError": False}}

    async def noisy_call(*_args, **_kwargs):
        await asyncio.sleep(0.001)
        return 1.0, 200, {"error": "rate_limited"}

    monkeypatch.setattr(quiet, "tool_call", quiet_call)
    monkeypatch.setattr(noisy, "tool_call", noisy_call)
    result = asyncio.run(
        quiet.noisy_neighbor_isolation(noisy, 0.05, 2, 0.01, 5)
    )

    assert result["benign_tenant"]["contention_samples"] > 0
    assert result["benign_tenant"]["error_drop_rate_percent"] == 0
    assert result["noisy_tenant"]["rate_limited"] > 0
    assert result["benign_tenant"]["baseline_p99_ms"] == 2


def test_json_out_alias_and_markdown_summary_export(tmp_path):
    args = _parse_args(["--json-out", str(tmp_path / "results.json")])
    assert args.json_out == tmp_path / "results.json"

    result = {
        "control_plane_latency": {"status": "not_run", "reason": "test"},
        "guardrail_efficacy_matrix": {"counts": {}, "categories": {}},
        "noisy_neighbor_isolation": {"status": "not_run", "reason": "test"},
    }
    rendered = _render_markdown_summary(result)
    assert "Control-plane latency" in rendered
    assert "Noisy-neighbor tenant isolation" in rendered
    _write_result_files(result, args)
    assert json.loads(args.json_out.read_text(encoding="ascii")) == result
    assert args.json_out.with_suffix(".md").read_text(encoding="utf-8") == rendered


def test_burst_records_transport_errors_instead_of_aborting(monkeypatch):
    benchmark = GatewayBenchmarks(None, "http://unused", {})

    async def fail(*_args, **_kwargs):
        raise httpx.ReadError("simulated transport failure")

    monkeypatch.setattr(benchmark, "tool_call", fail)
    result = asyncio.run(benchmark.burst(3, 1))

    assert result["total_requests"] == 3
    assert result["http_2xx"] == 0
    assert result["transport_errors"] == {"ReadError": 3}
    assert result["warmup_requests"] == 3
    assert result["warmup_http_2xx"] == 0
    assert result["warmup_transport_errors"] == {"ReadError": 3}


def test_offline_corpus_reports_full_counts_and_stage_ablation():
    results = _offline_query_accuracy(["PROJ", "DEMO", "TEST"], "OUTSIDE")
    assert results["jql"]["counts"] == {
        "tp": 63, "fn": 0, "fp": 0, "tn": 60, "inconclusive": 0
    }
    assert results["teradata_sql"]["counts"] == {
        "tp": 70, "fn": 0, "fp": 0, "tn": 60, "inconclusive": 0
    }
    assert results["combined"]["counts"]["tp"] == 133
    assert results["combined"]["counts"]["tn"] == 120
