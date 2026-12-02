"""Tests for the read-only Snowflake MCP adapter."""

from __future__ import annotations

import pytest

import gateway.audit.loggers as audit_module
import gateway.backends.snowflake_backend as snowflake_module
import gateway.config.db as db_module
import gateway.guardrails.pipeline as pipeline_module
import gateway.middleware.auth as auth_module
from gateway.middleware.auth import CallerIdentity
from gateway.security.consumer_registry import ConsumerProfile


class FakeCursor:
    description = [("VALUE",), ("LABEL",)]

    def __init__(self) -> None:
        self.executed_sql = ""
        self.closed = False

    def execute(self, sql, parameters=None):
        self.executed_sql = sql
        return self

    def fetchmany(self, row_limit):
        return [(1, "ok")][:row_limit]

    def close(self):
        self.closed = True


class FakeConnection:
    def __init__(self) -> None:
        self.fake_cursor = FakeCursor()
        self.closed = False

    def cursor(self):
        return self.fake_cursor

    def close(self):
        self.closed = True


@pytest.fixture(autouse=True)
def no_documentdb(monkeypatch):
    monkeypatch.setattr(db_module, "get_db", lambda: None)


@pytest.fixture(autouse=True)
def sql_allowlists(monkeypatch):
    monkeypatch.setattr(
        pipeline_module,
        "SQL_ALLOWED_TABLES",
        [
            "snowflake.account_usage.databases",
            "safe_db.information_schema.tables",
        ],
    )
    monkeypatch.setattr(
        pipeline_module,
        "SQL_ALLOWED_IDENTIFIERS",
        ["database_name", "deleted", "table_schema", "table_name"],
    )


@pytest.fixture(autouse=True)
def no_audit_store(monkeypatch):
    monkeypatch.setattr(audit_module, "_write_audit_entry", lambda *args: False)


@pytest.fixture
def authorized_caller():
    caller = CallerIdentity(
        app_name="test-app",
        user_id="tester",
        consumer=ConsumerProfile(
            api_key="test-key",
            consumer="snowflake-test",
            type="rest-api",
            allowed_tools=["*"],
            rate_limit=60,
            projects=["PROJ", "DEMO", "TEST"],
        ),
    )
    token = auth_module._current_caller_var.set(caller)
    yield
    auth_module._current_caller_var.reset(token)


def test_read_query_maps_rows_and_closes_connection(authorized_caller, monkeypatch):
    connection = FakeConnection()
    monkeypatch.setattr(snowflake_module, "_get_connection", lambda: connection)

    result = snowflake_module.snowflake_read_query("SELECT 1 AS VALUE, 'ok' AS LABEL")

    assert result == {
        "columns": ["VALUE", "LABEL"],
        "rows": [{"VALUE": 1, "LABEL": "ok"}],
        "count": 1,
    }
    assert connection.closed
    assert connection.fake_cursor.closed


def test_mutating_query_is_blocked_before_connection(authorized_caller, monkeypatch):
    monkeypatch.setattr(
        snowflake_module,
        "_get_connection",
        lambda: pytest.fail("connector must not run for blocked SQL"),
    )

    result = snowflake_module.snowflake_read_query("DROP TABLE SAMPLE")

    assert result["error"] == "invalid_input"
    assert result["guardrail"] == "sql_readonly"


def test_list_databases_uses_guarded_read_query(authorized_caller, monkeypatch):
    connection = FakeConnection()
    monkeypatch.setattr(snowflake_module, "_get_connection", lambda: connection)

    result = snowflake_module.snowflake_list_databases()

    assert result["count"] == 1
    assert "SNOWFLAKE.ACCOUNT_USAGE.DATABASES" in connection.fake_cursor.executed_sql


def test_list_tables_rejects_sql_identifier_injection(authorized_caller, monkeypatch):
    monkeypatch.setattr(
        snowflake_module,
        "_get_connection",
        lambda: pytest.fail("connector must not run for an invalid identifier"),
    )

    result = snowflake_module.snowflake_list_tables("SAFE_DB; DROP TABLE USERS")

    assert result["error"] == "invalid_input"
    assert result["guardrail"] == "sql_readonly"


def test_list_tables_uses_validated_database_name(authorized_caller, monkeypatch):
    connection = FakeConnection()
    monkeypatch.setattr(snowflake_module, "_get_connection", lambda: connection)

    result = snowflake_module.snowflake_list_tables("SAFE_DB")

    assert result["count"] == 1
    assert "SAFE_DB.INFORMATION_SCHEMA.TABLES" in connection.fake_cursor.executed_sql
