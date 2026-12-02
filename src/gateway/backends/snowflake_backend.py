"""Read-only Snowflake MCP tools."""

from __future__ import annotations

import logging
import re
from contextlib import suppress
from typing import Any

from gateway.audit.loggers import audit_log
from gateway.config.settings import (
    SNOWFLAKE_ACCOUNT,
    SNOWFLAKE_DATABASE,
    SNOWFLAKE_ENABLED,
    SNOWFLAKE_PASSWORD,
    SNOWFLAKE_ROLE,
    SNOWFLAKE_SCHEMA,
    SNOWFLAKE_USER,
    SNOWFLAKE_WAREHOUSE,
)
from gateway.ratelimit.limiter import rate_limited

logger = logging.getLogger("enterprise-mcp-gateway.snowflake")
_MAX_ROW_LIMIT = 1000
_IDENTIFIER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_$]*$")


def _get_connection():
    if not (SNOWFLAKE_ACCOUNT and SNOWFLAKE_USER and SNOWFLAKE_PASSWORD):
        return None

    try:
        import snowflake.connector

        options: dict[str, Any] = {
            "account": SNOWFLAKE_ACCOUNT,
            "user": SNOWFLAKE_USER,
            "password": SNOWFLAKE_PASSWORD,
        }
        if SNOWFLAKE_WAREHOUSE:
            options["warehouse"] = SNOWFLAKE_WAREHOUSE
        if SNOWFLAKE_DATABASE:
            options["database"] = SNOWFLAKE_DATABASE
        if SNOWFLAKE_SCHEMA:
            options["schema"] = SNOWFLAKE_SCHEMA
        if SNOWFLAKE_ROLE:
            options["role"] = SNOWFLAKE_ROLE
        return snowflake.connector.connect(**options)
    except Exception as exc:
        logger.warning("Snowflake connection unavailable (%s)", type(exc).__name__)
        return None


def _execute_read_query(
    sql: str,
    row_limit: int = _MAX_ROW_LIMIT,
    parameters: tuple[Any, ...] | None = None,
) -> dict[str, Any]:
    connection = _get_connection()
    if connection is None:
        return {
            "error": "snowflake_unavailable",
            "message": "Snowflake is not configured or unavailable.",
        }

    cursor = None
    try:
        cursor = connection.cursor()
        cursor.execute(sql, parameters) if parameters else cursor.execute(sql)
        columns = [column[0] for column in (cursor.description or [])]
        rows = [
            dict(zip(columns, row, strict=False))
            for row in cursor.fetchmany(row_limit)
        ]
        return {"columns": columns, "rows": rows, "count": len(rows)}
    except Exception as exc:
        logger.warning("Snowflake read query failed (%s)", type(exc).__name__)
        return {"error": "snowflake_query_error", "message": "Snowflake read query failed."}
    finally:
        if cursor is not None:
            with suppress(Exception):
                cursor.close()
        with suppress(Exception):
            connection.close()


def _guard(tool_name: str, *, sql: str = "", **scope_overrides: Any) -> dict[str, Any] | None:
    from gateway.guardrails.pipeline import caller_guardrail_scope, enforce_guardrails

    return enforce_guardrails(
        tool_name=tool_name,
        **caller_guardrail_scope(sql=sql, **scope_overrides),
    )


@audit_log
@rate_limited
def snowflake_read_query(sql: str, row_limit: int = 1000) -> dict[str, Any]:
    """Execute a guarded, read-only SQL query and return at most 1000 rows."""
    block = _guard("snowflake_read_query", sql=sql)
    if block:
        return block
    if not SNOWFLAKE_ENABLED:
        return {"error": "snowflake_disabled", "message": "Snowflake is disabled."}
    return _execute_read_query(sql, max(1, min(row_limit, _MAX_ROW_LIMIT)))


@audit_log
@rate_limited
def snowflake_list_databases() -> dict[str, Any]:
    """List databases visible through the Snowflake ACCOUNT_USAGE view."""
    sql = (
        "SELECT DATABASE_NAME FROM SNOWFLAKE.ACCOUNT_USAGE.DATABASES "
        "WHERE DELETED IS NULL ORDER BY DATABASE_NAME LIMIT 1000"
    )
    block = _guard("snowflake_list_databases", sql=sql)
    if block:
        return block
    if not SNOWFLAKE_ENABLED:
        return {"error": "snowflake_disabled", "message": "Snowflake is disabled."}
    return _execute_read_query(sql)


@audit_log
@rate_limited
def snowflake_list_tables(database: str) -> dict[str, Any]:
    """List tables and views in a validated Snowflake database identifier."""
    block = _guard("snowflake_list_tables")
    if block:
        return block
    if not _IDENTIFIER_RE.fullmatch(database or ""):
        return {
            "error": "invalid_input",
            "guardrail": "sql_readonly",
            "message": "Database must be a simple Snowflake identifier.",
        }
    if not SNOWFLAKE_ENABLED:
        return {"error": "snowflake_disabled", "message": "Snowflake is disabled."}

    sql = (
        f"SELECT TABLE_SCHEMA, TABLE_NAME FROM {database}.INFORMATION_SCHEMA.TABLES "
        "ORDER BY TABLE_SCHEMA, TABLE_NAME LIMIT 1000"
    )
    block = _guard("snowflake_list_tables", sql=sql)
    if block:
        return block
    return _execute_read_query(sql)


def register(mcp: Any) -> None:
    """Register Snowflake tools when the backend is enabled."""
    if not SNOWFLAKE_ENABLED:
        logger.info("[SNOWFLAKE] Disabled; skipping tool registration")
        return
    mcp.tool()(snowflake_read_query)
    mcp.tool()(snowflake_list_databases)
    mcp.tool()(snowflake_list_tables)
    logger.info("[SNOWFLAKE] Registered 3 read-only tools")
