"""Tests for the local paper benchmark setup and auth checks."""

from __future__ import annotations

import asyncio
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
    _offline_query_accuracy,
    _resolve_hs256_jwt,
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
        "teradata_read_query",
    }


def test_local_registry_mode_seeds_active_consumer_and_tools(monkeypatch):
    from benchmarks.local_registry import LocalRegistryClient

    monkeypatch.setenv("MCP_BENCHMARK_LOCAL_REGISTRY", "true")
    monkeypatch.setenv("MCP_API_KEY", "local-benchmark-key")
    monkeypatch.setenv("MCP_BENCHMARK_CONSUMER", "paper-benchmark")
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


def test_burst_records_transport_errors_instead_of_aborting(monkeypatch):
    benchmark = GatewayBenchmarks(None, "http://unused", {})

    async def fail(*_args, **_kwargs):
        raise httpx.ReadError("simulated transport failure")

    monkeypatch.setattr(benchmark, "tool_call", fail)
    result = asyncio.run(benchmark.burst(3, 1))

    assert result["total_requests"] == 3
    assert result["http_2xx"] == 0
    assert result["transport_errors"] == {"ReadError": 3}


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
