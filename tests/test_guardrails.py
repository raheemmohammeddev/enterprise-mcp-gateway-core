"""
Enterprise MCP Gateway - Guardrail Pipeline Unit Tests.

Tests the 7-step composable security guardrail pipeline with coverage
for pass/block scenarios on each individual check and the orchestrator.
"""


import pytest

import gateway.guardrails.pipeline as pipeline_module
from gateway.guardrails.pipeline import (
    check_project_scope,
    check_tool_active,
    check_tool_authorization,
    check_user_write_authorization,
    check_write_credential_attribution,
    check_write_rate_limit,
    enforce_guardrails,
    validate_jql_input,
    validate_sql_readonly,
)


@pytest.fixture(autouse=True)
def generic_write_groups(monkeypatch):
    import gateway.config.db as db_module

    monkeypatch.setattr(
        pipeline_module,
        "WRITE_AD_GROUPS",
        ["mcp-admins", "mcp-developers"],
    )
    monkeypatch.setattr(pipeline_module, "TOOL_REGISTRY_FAIL_CLOSED", False)
    monkeypatch.setattr(pipeline_module, "SQL_ALLOWED_TABLES", ["employees"])
    monkeypatch.setattr(pipeline_module, "SQL_ALLOWED_IDENTIFIERS", ["id", "name"])
    monkeypatch.setattr(db_module, "get_db", lambda: None)

# ======================================================================
# Guardrail 0: Tool Active Check
# ======================================================================

class TestToolActiveCheck:
    def test_active_tool_passes(self, monkeypatch):
        class FakeCollection:
            def find_one(self, query):
                assert query == {"tool_name": "any_tool"}
                return {"tool_name": "any_tool", "is_active": True}

        monkeypatch.setattr(
            "gateway.config.db.get_db",
            lambda: {"mcp_tool_registry": FakeCollection()},
        )
        monkeypatch.setattr(pipeline_module, "TOOL_REGISTRY_FAIL_CLOSED", True)
        assert check_tool_active("any_tool") is None

    def test_missing_tool_fails_closed(self, monkeypatch):
        class FakeCollection:
            def find_one(self, query):
                return None

        monkeypatch.setattr(
            "gateway.config.db.get_db",
            lambda: {"mcp_tool_registry": FakeCollection()},
        )
        monkeypatch.setattr(pipeline_module, "TOOL_REGISTRY_FAIL_CLOSED", True)
        result = check_tool_active("missing_tool")
        assert result["guardrail"] == "tool_active"

    def test_unavailable_registry_can_fail_open(self, monkeypatch):
        monkeypatch.setattr(pipeline_module, "TOOL_REGISTRY_FAIL_CLOSED", False)
        assert check_tool_active("any_tool") is None


# ======================================================================
# Guardrail 1: Tool Authorization
# ======================================================================

class TestToolAuthorization:
    def test_wildcard_allows_all(self):
        assert check_tool_authorization("jira_create_issue", ["*"]) is None

    def test_exact_match_allows(self):
        allowed = ["jira_create_issue", "jira_get_issue_details"]
        assert check_tool_authorization("jira_create_issue", allowed) is None

    def test_missing_tool_blocks(self):
        result = check_tool_authorization("jira_create_issue", ["neo4j_run_query"])
        assert result is not None
        assert result["error"] == "forbidden"
        assert result["guardrail"] == "tool_authorization"

    def test_empty_list_blocks(self):
        result = check_tool_authorization("jira_create_issue", [])
        assert result is not None
        assert result["error"] == "forbidden"


# ======================================================================
# Guardrail 2: User Write Authorization
# ======================================================================

class TestUserWriteAuthorization:
    def test_non_write_tool_passes(self):
        """Read tools always pass write auth."""
        assert check_user_write_authorization("get_jira_issues", [], "ai-agent") is None

    def test_non_agent_passes(self):
        """Non-ai-agent consumers skip write auth check."""
        assert check_user_write_authorization("jira_create_issue", [], "developer") is None

    def test_matching_group_passes(self):
        result = check_user_write_authorization(
            "jira_create_issue",
            ["mcp-admins", "Other-Group"],
            "ai-agent",
        )
        assert result is None

    def test_no_matching_group_blocks(self):
        result = check_user_write_authorization(
            "jira_create_issue",
            ["Unrelated-Group"],
            "ai-agent",
        )
        assert result is not None
        assert result["guardrail"] == "user_write_auth"

    def test_case_insensitive_matching(self):
        result = check_user_write_authorization(
            "jira_create_issue",
            ["MCP-ADMINS"],  # case-insensitive
            "ai-agent",
        )
        assert result is None


# ======================================================================
# Guardrail 3: Write Credential Attribution
# ======================================================================

class TestWriteCredentialAttribution:
    def test_user_pat_passes(self):
        assert check_write_credential_attribution(
            "jira_create_issue", "request_header", "ai-agent"
        ) is None

    def test_profile_pat_passes(self):
        assert check_write_credential_attribution(
            "jira_create_issue", "profile", "ai-agent"
        ) is None

    def test_server_config_blocks(self):
        result = check_write_credential_attribution(
            "jira_create_issue", "server_config", "ai-agent"
        )
        assert result is not None
        assert result["guardrail"] == "write_credential_attribution"

    def test_read_tool_passes(self):
        assert check_write_credential_attribution(
            "get_jira_issues", "server_config", "ai-agent"
        ) is None

    def test_non_agent_passes(self):
        assert check_write_credential_attribution(
            "jira_create_issue", "server_config", "developer"
        ) is None


# ======================================================================
# Guardrail 4: JQL Input Validation
# ======================================================================

class TestJqlValidation:
    def test_clean_jql_passes(self):
        assert validate_jql_input("get_jira_issues", "project = PROJ AND status = Open") is None

    def test_empty_jql_passes(self):
        assert validate_jql_input("get_jira_issues", "") is None

    def test_semicolon_drop_blocks(self):
        result = validate_jql_input("get_jira_issues", "project = PROJ; DROP TABLE users")
        assert result is not None
        assert result["guardrail"] == "input_validation"

    def test_comment_injection_blocks(self):
        result = validate_jql_input("get_jira_issues", "project = PROJ -- comment")
        assert result is not None

    def test_block_comment_injection_blocks(self):
        result = validate_jql_input("get_jira_issues", "project = PROJ /* bypass */ AND 1=1")
        assert result is not None

    def test_hex_escape_blocks(self):
        result = validate_jql_input("get_jira_issues", "project = 0x50524F4A")
        assert result is not None

    def test_length_limit(self):
        result = validate_jql_input("get_jira_issues", "a" * 2001)
        assert result is not None
        assert "maximum length" in result["message"]


# ======================================================================
# Guardrail 5: SQL Read-Only Validation
# ======================================================================

class TestSqlReadOnly:
    def test_select_passes(self):
        assert validate_sql_readonly("teradata_read_query", "SELECT * FROM employees") is None
        assert validate_sql_readonly(
            "teradata_read_query", "SELECT '-- not a comment' AS literal_value"
        ) is None

    def test_with_passes(self):
        sql = "WITH cte AS (SELECT 1) SELECT * FROM cte"
        assert validate_sql_readonly("teradata_read_query", sql) is None

    def test_insert_blocks(self):
        sql = "INSERT INTO users VALUES (1, 'test')"
        result = validate_sql_readonly("teradata_read_query", sql)
        assert result is not None
        assert result["guardrail"] == "sql_readonly"

    def test_drop_keyword_blocks(self):
        result = validate_sql_readonly("teradata_read_query", "SELECT 1; DROP TABLE users")
        assert result is not None  # Blocked by semicolon check

    def test_semicolon_blocks(self):
        result = validate_sql_readonly("teradata_read_query", "SELECT 1; SELECT 2")
        assert result is not None
        assert "Semicolons" in result["message"]

    def test_non_teradata_skipped(self):
        """Non-Teradata tools skip SQL validation."""
        assert validate_sql_readonly("jira_get_issue_details", "DROP TABLE users") is None

    def test_length_limit(self):
        result = validate_sql_readonly("teradata_read_query", "SELECT " + "a" * 5001)
        assert result is not None

    def test_empty_passes(self):
        assert validate_sql_readonly("teradata_read_query", "") is None

    def test_snowflake_cte_is_allowed(self):
        sql = "WITH cte_data AS (SELECT 1 AS value) SELECT value FROM cte_data"
        assert validate_sql_readonly("snowflake_read_query", sql) is None

    def test_teradata_cte_output_alias_is_query_local(self):
        sql = "WITH sample_cte AS (SELECT 1 AS value) SELECT value FROM sample_cte"
        assert validate_sql_readonly("teradata_read_query", sql) is None

    def test_cte_output_alias_does_not_bypass_physical_column_allowlist(self):
        sql = (
            "WITH cte_data AS (SELECT id AS secret FROM employees) "
            "SELECT secret FROM employees"
        )
        result = validate_sql_readonly("teradata_read_query", sql)
        assert result is not None
        assert result["guardrail"] == "sql_readonly"

    @pytest.mark.parametrize(
        "sql",
        [
            "SELECT 1 /* nested /* comment */ */",
            "SELECT 1 -- comment",
            "SELECT * FROM employees WHERE id = 1 UNION ALL SELECT * FROM secrets",
            "SELECT * FROM employees INTO OUTFILE 'x'",
            r"SELECT \u0053YSTEM$ABORT_SESSION()",
        ],
    )
    def test_obfuscation_or_prohibited_ast_is_rejected(self, sql):
        assert validate_sql_readonly("snowflake_read_query", sql) is not None

    def test_table_and_identifier_allowlists_are_enforced(self, monkeypatch):
        monkeypatch.setattr(pipeline_module, "SQL_ALLOWED_TABLES", ["employees"])
        monkeypatch.setattr(pipeline_module, "SQL_ALLOWED_IDENTIFIERS", ["name"])
        assert validate_sql_readonly(
            "teradata_read_query", "SELECT name FROM employees"
        ) is None
        assert validate_sql_readonly(
            "teradata_read_query", "SELECT salary FROM employees"
        ) is not None
        assert validate_sql_readonly(
            "teradata_read_query", "SELECT name FROM payroll"
        ) is not None


# ======================================================================
# Guardrail 6: Project Scope Enforcement
# ======================================================================

class TestProjectScope:
    def test_wildcard_allows_all(self):
        assert check_project_scope("jira_get_issue_details", ["*"], issue_key="ANY-123") is None

    def test_authorized_project_passes(self):
        assert check_project_scope("jira_get_issue_details", ["PROJ"], issue_key="PROJ-123") is None

    def test_unauthorized_project_blocks(self):
        result = check_project_scope("jira_get_issue_details", ["PROJ"], issue_key="OTHER-456")
        assert result is not None
        assert result["guardrail"] == "project_scope"
        assert "OTHER" in result["message"]

    @pytest.mark.parametrize(
        "issue_key",
        ["../../admin/../secrets", "PROJ-1/../secrets", "proj-1", "PROJ-no-number"],
    )
    def test_invalid_issue_key_format_blocks_even_with_wildcard(self, issue_key):
        result = check_project_scope(
            "jira_get_issue_details", ["*"], issue_key=issue_key
        )
        assert result is not None
        assert result["guardrail"] == "project_scope"

    def test_jql_project_extraction(self):
        result = check_project_scope(
            "get_jira_issues", ["PROJ"],
            jql="project = UNAUTHORIZED AND status = Open",
        )
        assert result is not None

    def test_jql_authorized_project(self):
        result = check_project_scope(
            "get_jira_issues", ["MYPROJ"],
            jql="project = MYPROJ AND status = Open",
        )
        assert result is None

    def test_jql_in_list_checks_every_project(self):
        result = check_project_scope(
            "get_jira_issues", ["PROJ"], jql="project IN (PROJ, OUTSIDE)"
        )
        assert result is not None
        assert "OUTSIDE" in result["message"]

    @pytest.mark.parametrize(
        "jql",
        [
            "project = PROJ /* outer /* nested */ */",
            "project = PROJ%20OR%20project%3DOTHER",
            "project = 0x50524F4A",
            "project = PROJ AND status = Open; project = OTHER",
            "project = PROJ AND (status = Open",
        ],
    )
    def test_structured_jql_rejects_evasion_and_invalid_scope(self, jql):
        assert validate_jql_input("get_jira_issues", jql) is not None


# ======================================================================
# Guardrail 7: Write Rate Limiting
# ======================================================================

class TestWriteRateLimit:
    def test_read_tool_skipped(self):
        assert check_write_rate_limit("consumer-1", "get_jira_issues") is None

    def test_write_within_limit(self):
        # Use a unique consumer to avoid cross-test pollution
        result = check_write_rate_limit("test-write-ok", "jira_create_issue")
        assert result is None


# ======================================================================
# Full Pipeline Orchestrator
# ======================================================================

class TestEnforceGuardrails:
    def test_all_pass(self):
        result = enforce_guardrails(
            tool_name="get_jira_issues",
            consumer_id="test-consumer",
            allowed_tools=["*"],
            projects=["*"],
        )
        assert result is None

    def test_unauthorized_tool_blocks(self):
        result = enforce_guardrails(
            tool_name="jira_create_issue",
            consumer_id="test-consumer",
            allowed_tools=["get_jira_issues"],
        )
        assert result is not None
        assert result["guardrail"] == "tool_authorization"

    def test_pipeline_short_circuits(self):
        """Pipeline stops at first failure (tool auth before write auth)."""
        result = enforce_guardrails(
            tool_name="jira_create_issue",
            consumer_id="test-consumer",
            allowed_tools=["neo4j_run_query"],
            consumer_type="ai-agent",
            user_groups=[],
        )
        assert result is not None
        assert result["guardrail"] == "tool_authorization"
