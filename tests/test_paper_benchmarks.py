"""Tests for the local paper benchmark setup and auth checks."""

from __future__ import annotations

import os
from types import SimpleNamespace

import pymongo
import pytest
from jose import jwt
from run_paper_benchmarks import (
    _assert_http_2xx,
    _ensure_benchmark_consumer,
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
    fake_db = {"mcp_consumers": collection}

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
    fake_db = {"mcp_consumers": collection}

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
