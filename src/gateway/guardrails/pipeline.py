"""
MCP Gateway - Seven-Stage, Eight-Check Composable Security Pipeline.

Every MCP tool invocation passes through enforce_guardrails(), which runs
8 independent checks in sequence, grouped into 7 policy stages. Each check
returns None (pass) or a structured error dict (block).

Guardrail 0: Tool Active Check         (registry lookup; disabled = blocked)
Guardrail 1: Tool Authorization         (consumer's allowed_tools whitelist)
Guardrail 2: User Write Authorization   (AD group gate for write tools)
Guardrail 3: Write Credential Attrib.   (personal PAT required for writes)
Guardrail 4: JQL Input Validation       (injection pattern blocking)
Guardrail 5: SQL Read-Only Validation   (DDL/DML blocking for Teradata)
Guardrail 6: Project Scope Enforcement  (consumer project whitelist)
Guardrail 7: Write Rate Limiting        (per-consumer mutation throttle)

Thresholds and allowlists are configured through environment-backed settings.

Design:
    - Fail-closed for tool-registry and authorization checks by default
    - Registry fail-open behavior is an explicit configuration option
    - Every blocked call returns a structured error with guardrail name
"""

from __future__ import annotations

import logging
import re
import threading
import time
import unicodedata
from typing import Any
from urllib.parse import unquote

import sqlglot
from sqlglot import exp
from sqlglot.optimizer.scope import Scope, ScopeType, traverse_scope

from gateway.config.settings import (
    GATEWAY_STDIO_TRUST_LOCAL,
    SQL_ALLOWED_IDENTIFIERS,
    SQL_ALLOWED_TABLES,
    TOOL_REGISTRY_COLLECTION,
    TOOL_REGISTRY_FAIL_CLOSED,
    USER_WRITE_AUTH_ENABLED,
    WRITE_AD_GROUPS,
    WRITE_RATE_LIMIT,
    WRITE_RATE_LIMIT_WINDOW,
)

logger = logging.getLogger("enterprise-mcp-gateway.guardrails")

# Write tools that require elevated authorization
_WRITE_TOOL_PREFIXES = {
    "jira_create",
    "jira_assign",
    "jira_transition",
    "jira_add_comment",
    "jira_attach",
}

_JQL_MAX_LENGTH = 2000
_JQL_MAX_TOKENS = 300
_JQL_MAX_DEPTH = 16
_SQL_MAX_LENGTH = 5000

_JQL_TOKEN_PATTERN = re.compile(
    r"(?P<space>\s+)"
    r"|(?P<comment>--[^\r\n]*|/\*|\*/|//)"
    r"|(?P<string>'(?:''|\\.|[^'])*'|\"(?:\"\"|\\.|[^\"])*\")"
    r"|(?P<operator>>=|<=|!=|!~|=|>|<|~)"
    r"|(?P<punct>[(),;])"
    r"|(?P<word>[^\s(),;=<>!~]+)",
    re.IGNORECASE,
)
_JQL_PROJECT_KEY = re.compile(r"^[A-Z][A-Z0-9_]{0,49}$")
_JIRA_ISSUE_KEY = re.compile(r"^[A-Z][A-Z0-9_]+-[0-9]+$")
_SQL_ENCODING_PATTERN = re.compile(r"%(?:[0-9a-fA-F]{2})|\\(?:u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2})")

# Per-consumer write rate tracking
_write_timestamps: dict[str, list[float]] = {}
_write_lock = threading.Lock()


def _is_write_tool(tool_name: str) -> bool:
    """Check if a tool is classified as a write operation."""
    return any(tool_name.startswith(prefix) for prefix in _WRITE_TOOL_PREFIXES)


# ======================================================================
# Individual Guardrail Checks
# ======================================================================

def check_tool_active(tool_name: str) -> dict[str, Any] | None:
    """Guardrail 0: Verify the tool is present and active in the registry.

    Returns:
        Error dict if disabled or unavailable under fail-closed policy.
    """
    try:
        from gateway.config.db import get_db

        db = get_db()
        if db is None:
            raise RuntimeError("tool registry is unavailable")
        record = db[TOOL_REGISTRY_COLLECTION].find_one({"tool_name": tool_name})
        if record is None:
            if TOOL_REGISTRY_FAIL_CLOSED:
                return {
                    "error": "tool_unavailable",
                    "guardrail": "tool_active",
                    "message": f"Tool '{tool_name}' is not registered as active.",
                }
            logger.warning(
                "[GUARDRAIL-0] Tool %s is absent from registry; fail-open enabled",
                tool_name,
            )
            return None
        if record.get("is_active", record.get("active", False)) is not True:
            return {
                "error": "tool_unavailable",
                "guardrail": "tool_active",
                "message": f"Tool '{tool_name}' is disabled.",
            }
        return None
    except Exception as exc:
        logger.warning("[GUARDRAIL-0] Tool registry lookup failed for %s: %s", tool_name, exc)
        if TOOL_REGISTRY_FAIL_CLOSED:
            return {
                "error": "tool_unavailable",
                "guardrail": "tool_active",
                "message": "Tool availability could not be verified.",
            }
        logger.warning("[GUARDRAIL-0] Allowing %s because fail-open is configured", tool_name)
        return None


def check_tool_authorization(
    tool_name: str, allowed_tools: list[str]
) -> dict[str, Any] | None:
    """Guardrail 1: Validate tool against consumer's allowed_tools whitelist.

    Args:
        tool_name: Requested MCP tool name.
        allowed_tools: Consumer's allowed tool list (or ['*'] for all).

    Returns:
        Error dict if unauthorized, None if allowed.
    """
    if "*" in allowed_tools:
        return None
    if tool_name in allowed_tools:
        return None

    return {
        "error": "forbidden",
        "guardrail": "tool_authorization",
        "message": f"Tool '{tool_name}' is not in your authorized tool list.",
    }


def check_user_write_authorization(
    tool_name: str,
    user_groups: list[str],
    consumer_type: str,
) -> dict[str, Any] | None:
    """Guardrail 2: AD group gate for write operations (ai-agent consumers only).

    Requires the user's AD groups to include at least one write-authorized group.
    Only enforced for ai-agent consumer types.

    Fail-closed: no configured AD groups = deny all writes.

    Args:
        tool_name: Requested MCP tool name.
        user_groups: User's Active Directory group memberships.
        consumer_type: Consumer type (only 'ai-agent' is checked).

    Returns:
        Error dict if unauthorized, None if allowed.
    """
    if not USER_WRITE_AUTH_ENABLED:
        return None
    if consumer_type != "ai-agent":
        return None
    if not _is_write_tool(tool_name):
        return None

    # Case-insensitive AD group matching
    user_groups_lower = {g.lower() for g in user_groups}
    write_groups_lower = {g.lower() for g in WRITE_AD_GROUPS}

    if user_groups_lower & write_groups_lower:
        return None

    return {
        "error": "forbidden",
        "guardrail": "user_write_auth",
        "message": (
            f"Write operations require membership in an authorized AD group. "
            f"Your groups do not include any of: {', '.join(WRITE_AD_GROUPS)}"
        ),
    }


def check_write_credential_attribution(
    tool_name: str,
    credential_source: str,
    consumer_type: str,
) -> dict[str, Any] | None:
    """Guardrail 3: Require personal PAT for write operations.

    Prevents mutations under the shared service account identity. Write tools
    require a credential with source 'request_header' or 'profile', not
    'server_config'.

    Args:
        tool_name: Requested MCP tool name.
        credential_source: Source of the Jira PAT ('request_header', 'profile', 'server_config').
        consumer_type: Consumer type.

    Returns:
        Error dict if using shared credentials for writes, None if OK.
    """
    if consumer_type != "ai-agent":
        return None
    if not _is_write_tool(tool_name):
        return None
    if credential_source in ("request_header", "profile"):
        return None

    return {
        "error": "forbidden",
        "guardrail": "write_credential_attribution",
        "message": (
            "Write operations require a personal access token (PAT) so changes "
            "are attributed to you, not the shared service account. "
            "Configure your PAT in your user profile or pass it via X-MCP-Jira-PAT header."
        ),
    }


def validate_jql_input(tool_name: str, jql: str) -> dict[str, Any] | None:
    """Guardrail 4: Lexically validate JQL and reject evasive query syntax.

    Args:
        tool_name: Requested MCP tool name.
        jql: The JQL query string to validate.

    Returns:
        Error dict if injection detected, None if clean.
    """
    if not jql:
        return None

    if len(jql) > _JQL_MAX_LENGTH:
        return {
            "error": "invalid_input",
            "guardrail": "input_validation",
            "message": f"JQL query exceeds maximum length ({_JQL_MAX_LENGTH} characters).",
        }

    tokens, issue = _tokenize_jql(jql)
    if issue:
        return _jql_error(issue)

    if len(tokens) > _JQL_MAX_TOKENS:
        return _jql_error("JQL query exceeds the maximum complexity.")

    depth = 0
    previous: tuple[str, str] | None = None
    for token in tokens:
        kind, value = token
        if kind == "word" and re.fullmatch(r"0x[0-9a-f]+", value, re.IGNORECASE):
            return _jql_error("Hexadecimal JQL literals are not permitted.")
        if kind == "punct" and value == ";":
            return _jql_error("Multiple JQL clauses are not permitted.")
        if kind == "punct" and value == "(":
            depth += 1
            if depth > _JQL_MAX_DEPTH:
                return _jql_error("JQL query exceeds the maximum nesting depth.")
        elif kind == "punct" and value == ")":
            depth -= 1
            if depth < 0:
                return _jql_error("JQL parentheses are unbalanced.")
        elif kind == "operator" and previous is None:
            return _jql_error("JQL query contains an operator without a left operand.")
        elif (
            kind == "operator"
            and previous is not None
            and previous[0] == "word"
            and previous[1].isdigit()
        ):
            return _jql_error("JQL comparisons must use a field name, not a numeric tautology.")
        elif (
            kind == "word"
            and value.upper() in {"AND", "OR"}
            and (previous is None or (
                previous[0] == "word" and previous[1].upper() in {"AND", "OR", "NOT"}
            ))
        ):
            return _jql_error("JQL boolean operators must separate clauses.")
        previous = token
    if depth != 0:
        return _jql_error("JQL parentheses are unbalanced.")
    if previous and previous[0] == "word" and previous[1].upper() in {"AND", "OR", "NOT"}:
        return _jql_error("JQL query ends with an incomplete boolean operator.")

    _, project_issue = _extract_jql_projects(tokens)
    if project_issue:
        return _jql_error(project_issue)

    return None


def _jql_error(message: str) -> dict[str, Any]:
    return {"error": "invalid_input", "guardrail": "input_validation", "message": message}


def _tokenize_jql(jql: str) -> tuple[list[tuple[str, str]], str | None]:
    normalized = unicodedata.normalize("NFKC", jql)
    for _ in range(3):
        decoded = unquote(normalized)
        if decoded == normalized:
            break
        normalized = decoded
    normalized = re.sub(
        r"\\u([0-9a-fA-F]{4})|\\x([0-9a-fA-F]{2})",
        lambda match: chr(int(match.group(1) or match.group(2), 16)),
        normalized,
    )
    if normalized != jql:
        return [], "Encoded or compatibility Unicode JQL is not permitted."

    tokens: list[tuple[str, str]] = []
    position = 0
    while position < len(normalized):
        match = _JQL_TOKEN_PATTERN.match(normalized, position)
        if match is None:
            return [], "JQL query contains an invalid token."
        position = match.end()
        kind = match.lastgroup
        if kind == "space":
            continue
        if kind == "comment":
            return [], "JQL comments are not permitted."
        value = match.group()
        if kind == "string":
            quote_char = value[0]
            if len(value) < 2 or value[-1] != quote_char:
                return [], "JQL string literal is incomplete."
            value = value[1:-1].replace(quote_char * 2, quote_char)
            tokens.append(("string", value))
        else:
            tokens.append((kind or "word", value))
    return tokens, None


def _extract_jql_projects(
    tokens: list[tuple[str, str]],
) -> tuple[set[str], str | None]:
    """Extract every positive project equality/list clause from lexical tokens."""
    projects: set[str] = set()
    for index, (kind, value) in enumerate(tokens):
        if kind != "word" or value.casefold() != "project":
            continue
        if index >= 2 and tokens[index - 2][1].casefold() == "order":
            continue
        if index + 1 >= len(tokens):
            return projects, "Project clauses require an explicit operator."
        operator = tokens[index + 1]
        if operator == ("operator", "="):
            if index + 2 >= len(tokens):
                return projects, "Project equality requires a project key."
            key_token = tokens[index + 2]
            candidates = [key_token]
        elif operator[0] == "word" and operator[1].casefold() == "in":
            if index + 2 >= len(tokens) or tokens[index + 2] != ("punct", "("):
                return projects, "Project IN clauses require a parenthesized key list."
            candidates = []
            cursor = index + 3
            expect_value = True
            while cursor < len(tokens) and tokens[cursor] != ("punct", ")"):
                current = tokens[cursor]
                if expect_value:
                    candidates.append(current)
                    expect_value = False
                elif current != ("punct", ","):
                    return projects, "Project IN clauses require comma-separated keys."
                else:
                    expect_value = True
                cursor += 1
            if cursor >= len(tokens) or not candidates or expect_value:
                return projects, "Project IN clauses contain an invalid key list."
        else:
            return projects, "Only project equality and positive IN clauses are permitted."

        for key_kind, key_value in candidates:
            key = key_value.strip().upper()
            if key_kind not in {"word", "string"} or not _JQL_PROJECT_KEY.fullmatch(key):
                return projects, "Project clauses must use literal project keys."
            projects.add(key)
    return projects, None


def validate_sql_readonly(tool_name: str, sql: str) -> dict[str, Any] | None:
    """Guardrail 5: Enforce read-only SQL for warehouse tools.

    Only single SELECT or WITH statements are permitted. All DDL and DML
    keywords are blocked.

    Args:
        tool_name: Requested MCP tool name.
        sql: The SQL query string to validate.

    Returns:
        Error dict if non-read-only SQL detected, None if clean.
    """
    if not sql:
        return None
    if not tool_name.startswith(("teradata_", "snowflake_")):
        return None

    if len(sql) > _SQL_MAX_LENGTH:
        return {
            "error": "invalid_input",
            "guardrail": "sql_readonly",
            "message": f"SQL query exceeds maximum length ({_SQL_MAX_LENGTH} characters).",
        }

    normalized = unicodedata.normalize("NFKC", sql)
    if normalized != sql or _SQL_ENCODING_PATTERN.search(sql):
        return {
            "error": "invalid_input",
            "guardrail": "sql_readonly",
            "message": "Encoded or compatibility Unicode SQL is not permitted.",
        }

    if ";" in normalized:
        return {
            "error": "invalid_input",
            "guardrail": "sql_readonly",
            "message": "Semicolons and stacked SQL statements are not permitted.",
        }

    if _has_sql_comments(normalized):
        return {
            "error": "invalid_input",
            "guardrail": "sql_readonly",
            "message": "SQL comments are not permitted.",
        }

    if not re.match(r"^\s*(SELECT|WITH)\b", normalized, re.IGNORECASE):
        return _sql_error("Only SELECT or WITH queries are permitted.")

    dialect = "teradata" if tool_name.startswith("teradata_") else "snowflake"
    try:
        statements = sqlglot.parse(normalized, read=dialect)
    except (sqlglot.errors.ParseError, ValueError) as exc:
        logger.info("[GUARDRAIL-5] SQL parse rejected for %s: %s", tool_name, exc)
        return _sql_error("SQL parsing failed; query rejected.")

    statements = [statement for statement in statements if statement is not None]
    if len(statements) != 1:
        return _sql_error("Exactly one SQL statement is permitted.")

    statement = statements[0]
    if statement.key not in {"select", "union", "intersect", "except"}:
        return _sql_error("Only SELECT or WITH queries are permitted.")

    blocked_nodes = {
        "alter", "command", "commit", "copy", "create", "delete", "drop",
        "execute", "grant", "insert", "into", "merge", "revoke", "rollback",
        "set", "truncate", "update", "use",
    }
    if any(node.key in blocked_nodes for node in statement.walk()):
        return _sql_error("SQL contains a prohibited DDL, DML, or execution node.")

    cte_names = {
        cte.alias_or_name.casefold()
        for cte in statement.find_all(exp.CTE)
        if cte.alias_or_name
    }
    cte_columns: set[str] = set()
    for cte in statement.find_all(exp.CTE):
        alias = cte.args.get("alias")
        declared_columns = alias.args.get("columns", []) if alias else []
        if declared_columns:
            cte_columns.update(column.name.casefold() for column in declared_columns)
        else:
            cte_columns.update(
                name.casefold() for name in getattr(cte.this, "named_selects", [])
            )
    allowed_tables = {value.casefold() for value in SQL_ALLOWED_TABLES}
    for table in statement.find_all(exp.Table):
        parts = [part.name for part in table.parts if getattr(part, "name", None)]
        if not parts:
            return _sql_error("Table-valued functions are not permitted.")
        table_name = ".".join(parts).casefold()
        if parts[-1].casefold() in cte_names:
            continue
        if table_name not in allowed_tables and parts[-1].casefold() not in allowed_tables:
            return _sql_error(f"Table '{table_name}' is not in the SQL allowlist.")

    allowed_identifiers = {value.casefold() for value in SQL_ALLOWED_IDENTIFIERS}
    for scope in traverse_scope(statement):
        cte_sources = {
            name.casefold()
            for name, source in scope.sources.items()
            if isinstance(source, Scope) and source.scope_type == ScopeType.CTE
        }
        only_cte_sources = bool(scope.sources) and len(cte_sources) == len(scope.sources)
        for column in scope.columns:
            name = column.name.casefold()
            qualifier = column.table.casefold()
            if name == "*" or qualifier in cte_sources:
                continue
            if not qualifier and only_cte_sources and name in cte_columns:
                continue
            qualified_name = f"{qualifier}.{name}" if qualifier else name
            if (
                name not in allowed_identifiers
                and qualified_name not in allowed_identifiers
            ):
                return _sql_error(f"Identifier '{qualified_name}' is not in the SQL allowlist.")

    return None


def _sql_error(message: str) -> dict[str, Any]:
    return {"error": "invalid_input", "guardrail": "sql_readonly", "message": message}


def _has_sql_comments(sql: str) -> bool:
    """Detect line and nested block comments without rejecting comment-like strings."""
    position = 0
    quote: str | None = None
    while position < len(sql):
        char = sql[position]
        if quote:
            if char == quote:
                if position + 1 < len(sql) and sql[position + 1] == quote:
                    position += 2
                    continue
                quote = None
            elif char == "\\" and position + 1 < len(sql):
                position += 2
                continue
            position += 1
            continue
        if char in {"'", '"', "`"}:
            quote = char
        elif sql.startswith("--", position) or sql.startswith("/*", position):
            return True
        position += 1
    return False


def check_project_scope(
    tool_name: str,
    projects: list[str],
    issue_key: str = "",
    jql: str = "",
) -> dict[str, Any] | None:
    """Guardrail 6: Validate project scope against consumer authorization.

    Extracts project keys from issue keys (e.g., 'PROJ-123' -> 'PROJ') and
    JQL strings, then checks against the consumer's authorized project list.

    Args:
        tool_name: Requested MCP tool name.
        projects: Consumer's authorized project list.
        issue_key: Optional issue key parameter.
        jql: Optional JQL query string.

    Returns:
        Error dict if unauthorized project access, None if OK.
    """
    unauthorized: list[str] = []
    if issue_key and (
        not isinstance(issue_key, str) or not _JIRA_ISSUE_KEY.fullmatch(issue_key)
    ):
        return {
            "error": "forbidden",
            "guardrail": "project_scope",
            "message": "Issue key does not match the permitted Jira issue-key format.",
        }

    if "*" in projects:
        return None

    if issue_key:
        project = issue_key.split("-")[0].upper()
        if project and project not in [p.upper() for p in projects]:
            unauthorized.append(project)

    # Validate all positive JQL project clauses using the same lexer as input
    # validation; this also prevents scope checks from overlooking IN lists.
    if jql:
        tokens, issue = _tokenize_jql(jql)
        if issue:
            return _jql_error(issue)
        jql_projects, issue = _extract_jql_projects(tokens)
        if issue:
            return _jql_error(issue)
        for project in jql_projects:
            if project not in [p.upper() for p in projects]:
                unauthorized.append(project)

    if unauthorized:
        return {
            "error": "forbidden",
            "guardrail": "project_scope",
            "message": (
                f"Access to project(s) {', '.join(set(unauthorized))} is not authorized. "
                f"Your authorized projects: {', '.join(projects)}"
            ),
        }

    return None


def check_write_rate_limit(
    consumer_id: str,
    tool_name: str,
) -> dict[str, Any] | None:
    """Guardrail 7: Per-consumer write rate limiting.

    Separate sliding window for write operations (default: 5 writes per 600s),
    independent of the general rate limiter.

    Args:
        consumer_id: The consumer's identifier.
        tool_name: Requested MCP tool name.

    Returns:
        Error dict with retry_after if limit exceeded, None if OK.
    """
    if not _is_write_tool(tool_name):
        return None

    now = time.time()
    window = WRITE_RATE_LIMIT_WINDOW
    limit = WRITE_RATE_LIMIT

    with _write_lock:
        if consumer_id not in _write_timestamps:
            _write_timestamps[consumer_id] = []

        # Prune timestamps outside the window
        _write_timestamps[consumer_id] = [
            ts for ts in _write_timestamps[consumer_id] if ts > now - window
        ]

        if len(_write_timestamps[consumer_id]) >= limit:
            oldest = _write_timestamps[consumer_id][0]
            wait = int(window - (now - oldest)) + 1
            return {
                "error": "write_rate_limited",
                "guardrail": "write_rate_limit",
                "message": (
                    f"Write rate limit reached ({limit} writes per {window}s). "
                    f"Please wait {wait} seconds before retrying."
                ),
                "retry_after_seconds": wait,
            }

        # Record the write timestamp
        _write_timestamps[consumer_id].append(now)

    return None


# ======================================================================
# Caller Scope Resolution
# ======================================================================

def caller_guardrail_scope(**overrides: Any) -> dict[str, Any]:
    """Resolve the current caller's guardrail scope into enforce_guardrails kwargs.

    The absence of a caller identity is never by itself a wildcard grant. The
    stdio transport runs without AuthMiddleware, so a stdio tool call has no
    CallerIdentity in the context; the scope returned in that case is empty and
    guardrail 1 denies the call with the standard 'tool_authorization' error.
    GATEWAY_STDIO_TRUST_LOCAL is the explicit, default-false opt-in that
    restores unrestricted local scope, and taking that path logs a WARNING.

    Args:
        **overrides: Per-call-site guardrail kwargs (jql, sql, issue_key,
            credential_source), applied last.

    Returns:
        Keyword arguments to splat into enforce_guardrails().
    """
    from gateway.middleware.auth import get_current_caller

    caller = get_current_caller()
    if caller and caller.consumer:
        scope: dict[str, Any] = {
            "consumer_id": caller.consumer.consumer,
            "consumer_type": caller.consumer.type,
            "allowed_tools": caller.consumer.allowed_tools,
            "projects": caller.consumer.projects,
            "user_groups": caller.user_groups,
        }
    elif GATEWAY_STDIO_TRUST_LOCAL:
        logger.warning(
            "[GUARDRAIL] INSECURE unrestricted scope granted to a caller with "
            "no identity (GATEWAY_STDIO_TRUST_LOCAL=true)"
        )
        scope = {
            "consumer_id": "stdio-local",
            "consumer_type": "developer",
            "allowed_tools": ["*"],
            "projects": ["*"],
            "user_groups": [],
        }
    else:
        scope = {
            "consumer_id": "",
            "consumer_type": "developer",
            "allowed_tools": [],
            "projects": [],
            "user_groups": [],
        }

    scope.update(overrides)
    return scope


# ======================================================================
# Pipeline Orchestrator
# ======================================================================

def enforce_guardrails(
    tool_name: str,
    consumer_id: str = "",
    consumer_type: str = "developer",
    allowed_tools: list[str] | None = None,
    projects: list[str] | None = None,
    user_groups: list[str] | None = None,
    credential_source: str = "server_config",
    jql: str = "",
    sql: str = "",
    issue_key: str = "",
) -> dict[str, Any] | None:
    """Run the 7-step composable security guardrail pipeline.

    Each check is independent and returns None (pass) or a structured error
    dict (block). The pipeline short-circuits on the first failure.

    Args:
        tool_name: The MCP tool being invoked.
        consumer_id: Consumer identifier for rate limiting.
        consumer_type: Consumer classification (developer, ai-agent, etc.).
        allowed_tools: Consumer's authorized tool list.
        projects: Consumer's authorized project list.
        user_groups: User's AD group memberships.
        credential_source: Source of the Jira PAT.
        jql: JQL query string (if applicable).
        sql: SQL query string (if applicable).
        issue_key: Jira issue key (if applicable).

    Returns:
        Structured error dict if any guardrail blocks, None if all pass.
    """
    # Only an omitted argument means "unscoped". An explicitly empty list is a
    # caller with no authorized tools or projects and must not widen to ['*'].
    if allowed_tools is None:
        allowed_tools = ["*"]
    if projects is None:
        projects = ["*"]
    if user_groups is None:
        user_groups = []

    checks = [
        # Guardrail 1: Tool Authorization
        lambda: check_tool_authorization(tool_name, allowed_tools),
        # Guardrail 0: Check tool status only after caller authorization.
        lambda: check_tool_active(tool_name),
        # Guardrail 2: User Write Authorization
        lambda: check_user_write_authorization(tool_name, user_groups, consumer_type),
        # Guardrail 3: Write Credential Attribution
        lambda: check_write_credential_attribution(tool_name, credential_source, consumer_type),
        # Guardrail 4: JQL Input Validation
        lambda: validate_jql_input(tool_name, jql),
        # Guardrail 5: SQL Read-Only Validation
        lambda: validate_sql_readonly(tool_name, sql),
        # Guardrail 6: Project Scope Enforcement
        lambda: check_project_scope(tool_name, projects, issue_key, jql),
        # Guardrail 7: Write Rate Limiting
        lambda: check_write_rate_limit(consumer_id, tool_name),
    ]

    for check in checks:
        result = check()
        if result is not None:
            logger.warning(
                "[GUARDRAIL-%s] BLOCKED tool=%s consumer=%s",
                result.get("guardrail", "unknown"),
                tool_name,
                consumer_id,
            )
            return result

    return None
