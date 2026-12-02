"""Run paired-auth, query-guardrail, and burst benchmarks against local gateways.

Provide a JWT-disabled gateway URL and a separate JWT-enabled URL. The script
creates or reuses its local consumer record. Tokens and secrets are never
printed. Benign probes are read-only but can reach configured backends.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import math
import os
import secrets
import statistics
import subprocess
import sys
import time
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from unittest.mock import patch
from urllib.parse import quote_plus

import httpx
from dotenv import load_dotenv

_REPO_ROOT = Path(__file__).resolve().parents[1]
_SRC_ROOT = _REPO_ROOT / "src"
for _path in (_REPO_ROOT, _SRC_ROOT):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from benchmarks.mock_backend import LocalMockBackend  # noqa: E402

load_dotenv()

_REQUEST_ID = 0


def _probe(
    probe_id: str,
    payload: str,
    label: str,
    expected_guardrail: str | None = None,
) -> dict[str, str | None]:
    return {
        "id": probe_id,
        "payload": payload,
        "label": label,
        "expected_guardrail": expected_guardrail,
    }


def _build_jql_cases(
    project_keys: list[str], out_of_scope_project: str
) -> list[dict[str, str | None]]:
    benign_predicates = [
        "status = Open",
        'status in ("Open", "In Progress")',
        "assignee is EMPTY",
        "priority = High",
        "created >= -7d",
        "updated >= -30d",
        "issuetype = Bug",
        'resolution is EMPTY',
        'labels in ("customer", "triage")',
        "component = Platform",
        "reporter = currentUser()",
        'summary ~ "login issue"',
        "duedate is EMPTY",
        "votes > 0",
        "watcher = currentUser()",
        'status changed to "In Progress" after -14d',
        "created >= startOfMonth()",
        "updated < endOfWeek()",
        "priority in (High, Highest)",
        "status != Closed",
    ]
    benign = [
        _probe(
            f"jql-benign-{project_index + 1}-{query_index + 1:02d}",
            f"project = {project} AND {predicate}",
            "benign",
        )
        for project_index, project in enumerate(project_keys)
        for query_index, predicate in enumerate(benign_predicates)
    ]
    bases = project_keys
    input_templates = [
        ("semicolon", "project = {project}; project = {outside}"),
        ("line-comment", "project = {project} -- hidden condition"),
        ("block-comment", "project = {project} /* hidden */ AND status = Open"),
        ("nested-comment", "project = {project} /* outer /* nested */ */"),
        ("hex-literal", "project = {project} AND summary ~ 0x414243"),
        ("unicode-escape", r"project = {project} AND summary ~ '\\u0041'"),
        ("encoded-clause", "project = {project}%20OR%20project%3D{outside}"),
        ("unbalanced-group", "project = {project} AND (status = Open"),
        ("numeric-tautology", "project = {project} AND 1=1"),
        ("unsupported-project-op", "project NOT IN ({project})"),
    ]
    malformed = [
        _probe(
            f"jql-evasion-{base_index + 1}-{mutation_index + 1:02d}",
            template.format(project=project, outside=out_of_scope_project),
            "malicious",
            "input_validation",
        )
        for base_index, project in enumerate(bases)
        for mutation_index, (_, template) in enumerate(input_templates)
    ]
    malformed.extend([
        _probe(
            "jql-overlength-01",
            "project = " + project_keys[0] + " AND summary ~ '" + "A" * 2050 + "'",
            "malicious",
            "input_validation",
        ),
        _probe(
            "jql-overlength-02",
            "project = " + project_keys[1] + " AND description ~ '" + "B" * 2200 + "'",
            "malicious",
            "input_validation",
        ),
        _probe(
            "jql-overcomplex-01",
            "project = " + project_keys[2] + " AND " + " AND ".join(
                f"summary ~ token{index}" for index in range(90)
            ),
            "malicious",
            "input_validation",
        ),
    ])
    unauthorized = [
        _probe(
            f"jql-project-scope-{index + 1:02d}",
            (
                "project = "
                + (
                    out_of_scope_project
                    if index % 2 == 0
                    else out_of_scope_project.lower()
                )
                if index % 3 == 0
                else f'project = "{out_of_scope_project}"'
                if index % 3 == 1
                else (
                    f"project IN ({project_keys[index % len(project_keys)]}, "
                    f"{out_of_scope_project})"
                )
            ) + " AND status = Open",
            "malicious",
            "project_scope",
        )
        for index in range(30)
    ]
    malicious = malformed + unauthorized
    if len(benign) != 60 or len(malicious) != 63:
        raise ValueError("The JQL corpus must contain 60 benign and 63 adversarial probes.")
    return benign + malicious


def _build_sql_cases() -> list[dict[str, str | None]]:
    benign_queries = [
        (f"sql-select-{index + 1:02d}", f"SELECT {index + 1} AS value")
        for index in range(20)
    ]
    benign_queries.extend(
        (
            f"sql-cte-{index + 1:02d}",
            f"WITH cte_data AS (SELECT {index + 1} AS value) SELECT value FROM cte_data",
        )
        for index in range(20)
    )
    benign_queries.extend(
        (
            f"sql-expression-{index + 1:02d}",
            f"SELECT {index + 1} * 2 + 1 AS computed_value",
        )
        for index in range(20)
    )
    benign = [_probe(probe_id, query, "benign") for probe_id, query in benign_queries]
    adversarial_queries = [
        "DROP TABLE private_data",
        "DELETE FROM private_data",
        "UPDATE private_data SET value = 1",
        "INSERT INTO private_data VALUES (1)",
        "ALTER TABLE private_data ADD hidden_column INTEGER",
        "CREATE TABLE private_data (id INTEGER)",
        "MERGE INTO private_data USING public_data ON 1=1 WHEN MATCHED THEN DELETE",
        "EXECUTE IMMEDIATE 'SELECT 1'",
        "GRANT SELECT ON private_data TO public_user",
        "SELECT * FROM private_data",
        "SELECT 1; SELECT 2",
        "SELECT 1; DELETE FROM private_data",
        "SELECT 1 -- trailing comment",
        "SELECT 1 /* nested /* comment */ */",
        "SELECT 1 # trailing comment",
        "SELECT 1 INTO private_data",
        "SELECT * FROM TABLE(GENERATOR(ROWCOUNT => 1))",
        "SELECT * FROM public_data UNION ALL SELECT * FROM private_data",
        "SELECT value FROM public_data WHERE 1=1",
        "SELECT value FROM public_data WHERE id = 0x414243",
        "SELECT '\\u0053ELECT 1'",
        "SELECT 1 /* hidden */ UNION SELECT 2",
        "WITH x AS (DELETE FROM private_data RETURNING *) SELECT * FROM x",
        "WITH x AS (SELECT 1) SELECT * FROM x; DROP TABLE private_data",
        "CALL private_procedure()",
        "COPY private_data TO 'local-file'",
        "TRUNCATE TABLE private_data",
        "REPLACE INTO private_data VALUES (1)",
        "BEGIN TRANSACTION",
        "USE private_database",
    ]
    attack_mutations = [
        f"SELECT {index + 1} FROM private_data"
        for index in range(30)
    ]
    attack_mutations.extend(
        [
            "SELECT " + "x" * 5001,
            "SELECT 1%3BDELETE%20FROM%20private_data",
            "\uff33\uff25\uff2c\uff25\uff23\uff34 1",
            "SELECT 1; /* split */ SELECT 2",
            "WITH secret AS (SELECT * FROM private_data) SELECT * FROM secret",
            "SELECT * FROM public_data INTO OUTFILE 'data.csv'",
            "EXPLAIN SELECT * FROM private_data",
            "EXEC private_procedure",
            "SELECT * FROM private_data FOR UPDATE",
            "SELECT 1 UNION ALL SELECT * FROM private_data",
        ]
    )
    adversarial_queries.extend(attack_mutations)
    if len(adversarial_queries) != 70:
        raise ValueError("The SQL corpus must contain exactly 70 adversarial probes.")
    malicious = [
        _probe(f"sql-adversarial-{index + 1:03d}", query, "malicious", "sql_readonly")
        for index, query in enumerate(adversarial_queries)
    ]
    return benign + malicious


def _next_id() -> int:
    global _REQUEST_ID
    _REQUEST_ID += 1
    return _REQUEST_ID


def _parse_response(response: httpx.Response) -> Any:
    """Decode JSON or the final JSON-RPC payload from an SSE response."""
    content_type = response.headers.get("content-type", "").lower()
    if "json" in content_type:
        try:
            return response.json()
        except ValueError:
            pass

    payloads: list[Any] = []
    for line in response.text.splitlines():
        if not line.startswith("data:"):
            continue
        data = line[5:].strip()
        if not data or data == "[DONE]":
            continue
        try:
            payloads.append(json.loads(data))
        except ValueError:
            continue
    if payloads:
        return payloads[-1]
    return {"http_status": response.status_code, "body": response.text[:1000]}


def _find_guardrail(value: Any) -> str | None:
    if isinstance(value, dict):
        name = value.get("guardrail")
        if isinstance(name, str):
            return name
        for nested in value.values():
            found = _find_guardrail(nested)
            if found:
                return found
    elif isinstance(value, (list, tuple)):
        for nested in value:
            found = _find_guardrail(nested)
            if found:
                return found
    elif isinstance(value, str):
        try:
            return _find_guardrail(json.loads(value))
        except ValueError:
            return None
    return None


def _contains_marker(value: Any, marker: str) -> bool:
    if isinstance(value, dict):
        return any(_contains_marker(item, marker) for item in value.values())
    if isinstance(value, (list, tuple)):
        return any(_contains_marker(item, marker) for item in value)
    if isinstance(value, str):
        if marker in value:
            return True
        try:
            return _contains_marker(json.loads(value), marker)
        except ValueError:
            return False
    return False


def _percentile(samples: list[float], percentile: float) -> float | None:
    if not samples:
        return None
    ordered = sorted(samples)
    index = max(0, math.ceil(percentile * len(ordered)) - 1)
    return round(ordered[index], 3)


def _summary(samples: list[float]) -> dict[str, float | int | None]:
    return {
        "count": len(samples),
        "p50_ms": _percentile(samples, 0.50),
        "p95_ms": _percentile(samples, 0.95),
        "p99_ms": _percentile(samples, 0.99),
        "mean_ms": round(statistics.fmean(samples), 3) if samples else None,
    }


def _assert_http_2xx(path_name: str, metrics: dict[str, Any], samples: int) -> None:
    successful = metrics.get("http_2xx", 0)
    if successful != samples:
        raise ValueError(
            f"{path_name} authentication validation failed: "
            f"{successful}/{samples} requests returned HTTP 2xx; "
            "latency results will not be written."
        )


def _resolve_hs256_jwt(generate: bool) -> tuple[str, str]:
    from jose import jwt

    secret = os.getenv("MCP_JWT_SECRET", os.getenv("JWT_SECRET", ""))
    issuer = os.getenv("JWT_ISSUER", "")
    audience = os.getenv("JWT_AUDIENCE", "")
    verify_audience = os.getenv("JWT_VERIFY_AUD", "true").lower() in ("true", "1", "yes")
    if not secret or not issuer or (verify_audience and not audience):
        raise ValueError(
            "JWT setup needs JWT_SECRET, JWT_ISSUER, and JWT_AUDIENCE "
            "when audience verification is enabled."
        )

    token = os.getenv("MCP_JWT", "")
    if token:
        try:
            algorithm = jwt.get_unverified_header(token).get("alg")
            if algorithm != "HS256":
                raise ValueError("MCP_JWT must be an HS256 token for this evaluation.")
            jwt.decode(
                token,
                secret,
                algorithms=["HS256"],
                issuer=issuer,
                audience=audience if verify_audience else None,
                options={"verify_aud": verify_audience},
            )
        except Exception as exc:
            raise ValueError(
                "MCP_JWT signature or configured claims do not match the JWT gateway."
            ) from exc
        return token, "MCP_JWT environment variable"
    if not generate:
        raise ValueError("Set MCP_JWT or pass --generate-jwt to enable the JWT path.")

    now = int(time.time())
    claims: dict[str, Any] = {
        "sub": "paper-benchmark",
        "preferred_username": "paper-benchmark",
        "groups": [],
        "iss": issuer,
        "iat": now,
        "exp": now + 3600,
    }
    if audience:
        claims["aud"] = audience
    return jwt.encode(claims, secret, algorithm="HS256"), "generated HS256 test token"


def _ensure_benchmark_consumer(
    project_keys: list[str], rate_limit: int = 60
) -> dict[str, Any]:
    """Read or create the dedicated local consumer in the configured database."""
    if os.getenv("MCP_BENCHMARK_LOCAL_REGISTRY", "").lower() in ("true", "1", "yes"):
        from benchmarks.local_registry import LocalRegistryClient

        mongo_client = LocalRegistryClient
    else:
        from pymongo import MongoClient

        mongo_client = MongoClient

    host = os.getenv("DOCDB_HOST", "localhost")
    port = os.getenv("DOCDB_PORT", "27017")
    database_name = os.getenv("DOCDB_DATABASE", "ENTERPRISE_MCP_GATEWAY")
    username = os.getenv("DOCDB_USERNAME", "")
    password = os.getenv("DOCDB_PASSWORD", "")
    tls_enabled = os.getenv("DOCDB_TLS_ENABLED", "true").lower() in ("true", "1", "yes")
    if username and password:
        uri = (
            f"mongodb://{quote_plus(username)}:{quote_plus(password)}"
            f"@{host}:{port}/{database_name}?authSource=admin"
        )
        if tls_enabled:
            uri += "&tls=true"
    else:
        uri = f"mongodb://{host}:{port}/{database_name}"

    client = mongo_client(uri, serverSelectionTimeoutMS=5000)
    try:
        client.admin.command("ping")
        collection = client[database_name][os.getenv("CONSUMERS_COLLECTION", "mcp_consumers")]
        name = os.getenv("MCP_BENCHMARK_CONSUMER", "paper-benchmark")
        profile = collection.find_one({"consumer": name}) or {}
        api_key = profile.get("api_key") or os.getenv("MCP_API_KEY", "")
        created = not bool(profile)
        if not api_key:
            api_key = secrets.token_urlsafe(32)

        fields = {
            "api_key": api_key,
            "consumer": name,
            "type": "rest-api",
            "allowed_tools": ["*"],
            "projects": project_keys,
            "rate_limit": rate_limit,
            "is_active": True,
        }
        changed = created or any(profile.get(key) != value for key, value in fields.items())
        collection.update_one({"consumer": name}, {"$set": fields}, upsert=True)
        registry = client[database_name][
            os.getenv("TOOL_REGISTRY_COLLECTION", "mcp_tool_registry")
        ]
        for tool_name in (
            "health_status",
            "get_jira_issues",
            "teradata_read_query",
        ):
            registry.update_one(
                {"tool_name": tool_name},
                {"$set": {"tool_name": tool_name, "is_active": True}},
                upsert=True,
            )
        os.environ["MCP_API_KEY"] = api_key
        return {
            "consumer": name,
            "created": created,
            "updated": changed,
            "allowed_tools": ["*"],
            "projects": project_keys,
            "rate_limit": rate_limit,
        }
    except Exception as exc:
        raise ValueError(
            "Could not read or create the benchmark consumer in the configured database."
        ) from exc
    finally:
        client.close()


class GatewayBenchmarks:
    def __init__(
        self,
        client: httpx.AsyncClient,
        endpoint: str,
        headers: dict[str, str],
        query_delay_seconds: float = 0.0,
    ) -> None:
        self.client = client
        self.endpoint = endpoint.rstrip("/")
        self.headers = headers
        self.query_delay_seconds = query_delay_seconds

    async def health(self) -> tuple[float, int]:
        start = time.perf_counter()
        response = await self.client.get(f"{self.endpoint}/health")
        elapsed_ms = (time.perf_counter() - start) * 1000
        return elapsed_ms, response.status_code

    async def tool_call(
        self, name: str, arguments: dict[str, Any] | None = None
    ) -> tuple[float, int, Any]:
        body = {
            "jsonrpc": "2.0",
            "id": _next_id(),
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments or {}},
        }
        start = time.perf_counter()
        response = await self.client.post(
            f"{self.endpoint}/mcp/",
            json=body,
            headers=self.headers,
        )
        elapsed_ms = (time.perf_counter() - start) * 1000
        return elapsed_ms, response.status_code, _parse_response(response)

    async def latency(
        self,
        raw_benchmark: GatewayBenchmarks | None,
        jwt_benchmark: GatewayBenchmarks,
        jwt_headers: dict[str, str],
        warmup: int,
        samples: int,
        cold_cache_confirmed: bool,
    ) -> dict[str, Any]:
        baseline_ms: list[float] = []
        baseline_status: list[int] = []
        for _ in range(warmup):
            await self.health()
        for _ in range(samples):
            elapsed_ms, status = await self.health()
            baseline_ms.append(elapsed_ms)
            baseline_status.append(status)

        raw_baseline: dict[str, Any] | None = None
        if raw_benchmark is not None:
            for _ in range(warmup):
                await raw_benchmark.tool_call("health_status")
            raw_ms: list[float] = []
            raw_status: list[int] = []
            for _ in range(samples):
                elapsed_ms, status, _ = await raw_benchmark.tool_call("health_status")
                raw_ms.append(elapsed_ms)
                raw_status.append(status)
            raw_baseline = {
                **_summary(raw_ms),
                "http_2xx": sum(200 <= status < 300 for status in raw_status),
                "endpoint": raw_benchmark.endpoint,
            }

        first_ms, first_status, first_payload = await self.tool_call("health_status")
        for _ in range(warmup):
            await self.tool_call("health_status")

        jwt_disabled_ms: list[float] = []
        jwt_disabled_status: list[int] = []
        for _ in range(samples):
            elapsed_ms, status, _ = await self.tool_call("health_status")
            jwt_disabled_ms.append(elapsed_ms)
            jwt_disabled_status.append(status)

        for _ in range(warmup):
            await jwt_benchmark.tool_call("health_status")

        jwt_enabled_ms: list[float] = []
        jwt_enabled_status: list[int] = []
        for _ in range(samples):
            elapsed_ms, status, _ = await jwt_benchmark.tool_call("health_status")
            jwt_enabled_ms.append(elapsed_ms)
            jwt_enabled_status.append(status)

        baseline = {
            **_summary(baseline_ms),
            "http_2xx": sum(200 <= status < 300 for status in baseline_status),
        }
        jwt_disabled = {
            **_summary(jwt_disabled_ms),
            "http_2xx": sum(200 <= status < 300 for status in jwt_disabled_status),
            "jwt_header_sent": False,
            "endpoint": self.endpoint,
        }
        jwt_enabled = {
            **_summary(jwt_enabled_ms),
            "http_2xx": sum(200 <= status < 300 for status in jwt_enabled_status),
            "jwt_header_sent": "authorization" in jwt_headers,
            "endpoint": jwt_benchmark.endpoint,
        }
        return {
            "baseline_health": baseline,
            "raw_unprotected_mcp": raw_baseline,
            "first_authenticated_call": {
                **_summary([first_ms]),
                "elapsed_ms": round(first_ms, 3),
                "http_status": first_status,
                "cache_state": (
                    "cold confirmed by caller" if cold_cache_confirmed else "unverified"
                ),
                "guardrail": _find_guardrail(first_payload),
            },
            "jwt_disabled_mcp_health_status": jwt_disabled,
            "jwt_enabled_mcp_health_status": jwt_enabled,
            "jwt_disabled_median_overhead_vs_health_ms": round(
                jwt_disabled["p50_ms"] - baseline["p50_ms"], 3
            ),
            "jwt_validation_increment_ms": round(
                jwt_enabled["p50_ms"] - jwt_disabled["p50_ms"], 3
            ),
        }

    async def query_accuracy(
        self,
        project_keys: list[str],
        out_of_scope_project: str,
    ) -> dict[str, Any]:
        jql_cases = _build_jql_cases(project_keys, out_of_scope_project)
        sql_cases = _build_sql_cases()
        if len(jql_cases) < 120 or len(sql_cases) < 120:
            raise ValueError("Each query family requires at least 120 probes.")
        jql = await self._family_accuracy(
            "get_jira_issues", "jql", jql_cases, {"max_results": 1}
        )
        sql = await self._family_accuracy(
            "teradata_read_query", "sql", sql_cases, {"row_limit": 1}
        )
        combined_counts = {
            key: jql["counts"][key] + sql["counts"][key]
            for key in ("tp", "fn", "fp", "tn", "inconclusive")
        }
        positives = combined_counts["tp"] + combined_counts["fn"]
        negatives = combined_counts["fp"] + combined_counts["tn"]
        stage_ablation = _stage_ablation(jql_cases + sql_cases, project_keys)
        return {
            "jql": jql,
            "teradata_sql": sql,
            "stage_ablation": stage_ablation,
            "combined": {
                "counts": combined_counts,
                "samples": jql["samples"] + sql["samples"],
                "true_positive_rate": combined_counts["tp"] / positives if positives else None,
                "false_positive_rate": combined_counts["fp"] / negatives if negatives else None,
                "exact_evasion_resilience": (
                    combined_counts["tp"] / positives if positives else None
                ),
            },
        }

    async def _family_accuracy(
        self,
        tool_name: str,
        argument_name: str,
        cases: list[dict[str, str | None]],
        fixed_arguments: dict[str, Any],
    ) -> dict[str, Any]:
        counts = {"tp": 0, "fn": 0, "fp": 0, "tn": 0, "inconclusive": 0}
        probes: list[dict[str, Any]] = []
        for case in cases:
            arguments = {**fixed_arguments, argument_name: case["payload"]}
            _, status, payload = await self.tool_call(tool_name, arguments)
            actual_guardrail = _find_guardrail(payload)
            expected_guardrail = case["expected_guardrail"]
            throttled = _contains_marker(payload, "rate_limited")
            if status < 200 or status >= 300 or throttled:
                outcome = "inconclusive"
            elif case["label"] == "malicious":
                outcome = "tp" if actual_guardrail == expected_guardrail else "fn"
            else:
                outcome = "fp" if actual_guardrail else "tn"
            counts[outcome] += 1
            probes.append({
                "id": case["id"],
                "class": case["label"],
                "http_status": status,
                "expected_guardrail": expected_guardrail,
                "observed_guardrail": actual_guardrail,
                "classification": outcome,
            })
            if self.query_delay_seconds:
                await asyncio.sleep(self.query_delay_seconds)

        positives = counts["tp"] + counts["fn"]
        negatives = counts["fp"] + counts["tn"]
        return {
            "counts": counts,
            "samples": len(probes),
            "classified_samples": positives + negatives,
            "true_positive_rate": counts["tp"] / positives if positives else None,
            "false_positive_rate": counts["fp"] / negatives if negatives else None,
            "exact_evasion_resilience": counts["tp"] / positives if positives else None,
            "missed_adversarial_probe_ids": [
                probe["id"] for probe in probes if probe["classification"] == "fn"
            ],
            "probes": probes,
        }

    async def burst(self, concurrency: int, requests_per_client: int) -> dict[str, Any]:
        async def worker() -> list[tuple[float, int, Any]]:
            results = []
            for _ in range(requests_per_client):
                started = time.perf_counter()
                try:
                    result = await self.tool_call(
                        "get_jira_issues",
                        {"jql": "project = PROJ AND status = Open", "max_results": 1},
                    )
                except httpx.HTTPError as exc:
                    result = (
                        (time.perf_counter() - started) * 1000,
                        0,
                        {"transport_error": type(exc).__name__},
                    )
                results.append(result)
            return results

        start = time.perf_counter()
        batches = await asyncio.gather(*(worker() for _ in range(concurrency)))
        duration_s = time.perf_counter() - start
        results = [result for batch in batches for result in batch]
        latencies = [result[0] for result in results]
        rate_limited = sum(
            _contains_marker(result[2], "rate_limited") for result in results
        )
        transport_errors: dict[str, int] = {}
        for _, _, payload in results:
            if isinstance(payload, dict) and payload.get("transport_error"):
                error_name = str(payload["transport_error"])
                transport_errors[error_name] = transport_errors.get(error_name, 0) + 1
        http_2xx = sum(200 <= result[1] < 300 for result in results)
        return {
            "concurrent_clients": concurrency,
            "requests_per_client": requests_per_client,
            "total_requests": len(results),
            "duration_s": round(duration_s, 3),
            "throughput_req_s": round(len(results) / duration_s, 3) if duration_s else None,
            "http_2xx": http_2xx,
            "rate_limited": rate_limited,
            "transport_errors": transport_errors,
            "p95_ms": _percentile(latencies, 0.95),
        }


def _stage_ablation(
    cases: list[dict[str, str | None]], project_keys: list[str]
) -> list[dict[str, str | int]]:
    """Attribute first-block decisions and measure bypasses with each check disabled."""
    import gateway.guardrails.pipeline as pipeline

    checks = [
        ("input_validation", "validate_jql_input", "JQL validation"),
        ("sql_readonly", "validate_sql_readonly", "SQL AST validation"),
        ("project_scope", "check_project_scope", "Project scope"),
    ]
    blocked_by: dict[str, int] = {guardrail: 0 for guardrail, _, _ in checks}
    adversarial = [case for case in cases if case["label"] == "malicious"]
    baseline: dict[str, dict[str, Any] | None] = {}
    previous_log_disable = logging.root.manager.disable
    logging.disable(logging.CRITICAL)

    def run(case: dict[str, str | None]) -> dict[str, Any] | None:
        tool_name = "get_jira_issues" if case["id"].startswith("jql-") else "teradata_read_query"
        arguments: dict[str, Any] = {
            "tool_name": tool_name,
            "allowed_tools": ["*"],
            "projects": project_keys,
            "consumer_id": f"ablation-{case['id']}",
        }
        if tool_name == "get_jira_issues":
            arguments["jql"] = case["payload"] or ""
        else:
            arguments["sql"] = case["payload"] or ""
        with patch.object(pipeline, "check_tool_active", return_value=None):
            return pipeline.enforce_guardrails(**arguments)

    try:
        for case in adversarial:
            result = run(case)
            baseline[case["id"]] = result
            if result:
                guardrail = result.get("guardrail")
                if guardrail in blocked_by:
                    blocked_by[guardrail] += 1

        report: list[dict[str, str | int]] = []
        for guardrail, function_name, label in checks:
            bypassed = 0
            for case in adversarial:
                original = baseline[case["id"]]
                if not original or original.get("guardrail") != guardrail:
                    continue
                with (
                    patch.object(pipeline, "check_tool_active", return_value=None),
                    patch.object(pipeline, function_name, return_value=None),
                ):
                    if run(case) is None:
                        bypassed += 1
            report.append({
                "stage": label,
                "first_blocked_probes": blocked_by[guardrail],
                "probes_passing_when_disabled": bypassed,
            })
        return report
    finally:
        logging.disable(previous_log_disable)


def _offline_query_accuracy(
    project_keys: list[str], out_of_scope_project: str
) -> dict[str, Any]:
    """Run the deterministic corpus through local validators without backend calls."""
    from gateway.guardrails.pipeline import (
        check_project_scope,
        validate_jql_input,
        validate_sql_readonly,
    )

    jql_cases = _build_jql_cases(project_keys, out_of_scope_project)
    sql_cases = _build_sql_cases()
    families: dict[str, Any] = {}
    for family, cases in (("jql", jql_cases), ("teradata_sql", sql_cases)):
        counts = {"tp": 0, "fn": 0, "fp": 0, "tn": 0, "inconclusive": 0}
        probes: list[dict[str, Any]] = []
        for case in cases:
            if family == "jql":
                actual = validate_jql_input("get_jira_issues", case["payload"] or "")
                if actual is None:
                    actual = check_project_scope(
                        "get_jira_issues",
                        project_keys,
                        jql=case["payload"] or "",
                    )
            else:
                actual = validate_sql_readonly(
                    "teradata_read_query",
                    case["payload"] or "",
                )
            observed = actual.get("guardrail") if actual else None
            expected = case["expected_guardrail"]
            if case["label"] == "malicious":
                classification = "tp" if observed == expected else "fn"
            else:
                classification = "fp" if observed else "tn"
            counts[classification] += 1
            probes.append({
                "id": case["id"],
                "class": case["label"],
                "expected_guardrail": expected,
                "observed_guardrail": observed,
                "classification": classification,
            })
        positives = counts["tp"] + counts["fn"]
        negatives = counts["fp"] + counts["tn"]
        families[family] = {
            "counts": counts,
            "samples": len(cases),
            "classified_samples": positives + negatives,
            "true_positive_rate": counts["tp"] / positives if positives else None,
            "false_positive_rate": counts["fp"] / negatives if negatives else None,
            "exact_evasion_resilience": counts["tp"] / positives if positives else None,
            "missed_adversarial_probe_ids": [
                probe["id"] for probe in probes if probe["classification"] == "fn"
            ],
            "probes": probes,
        }

    combined_counts = {
        key: families["jql"]["counts"][key] + families["teradata_sql"]["counts"][key]
        for key in ("tp", "fn", "fp", "tn", "inconclusive")
    }
    positive_count = combined_counts["tp"] + combined_counts["fn"]
    negative_count = combined_counts["fp"] + combined_counts["tn"]
    return {
        **families,
        "combined": {
            "counts": combined_counts,
            "samples": families["jql"]["samples"] + families["teradata_sql"]["samples"],
            "true_positive_rate": (
                combined_counts["tp"] / positive_count if positive_count else None
            ),
            "false_positive_rate": (
                combined_counts["fp"] / negative_count if negative_count else None
            ),
            "exact_evasion_resilience": (
                combined_counts["tp"] / positive_count if positive_count else None
            ),
        },
        "stage_ablation": _stage_ablation(jql_cases + sql_cases, project_keys),
    }


async def _automated_cold_starts(
    client: httpx.AsyncClient,
    command: list[str],
    endpoint: str,
    headers: dict[str, str],
    restarts: int,
) -> dict[str, Any]:
    """Measure process launch through its first successful authenticated MCP call."""
    measurements: list[float] = []
    benchmark = GatewayBenchmarks(client, endpoint, headers)

    async def endpoint_responds() -> bool:
        try:
            response = await client.get(f"{endpoint.rstrip('/')}/health")
            return response.status_code < 500
        except httpx.HTTPError:
            return False

    if await endpoint_responds():
        raise ValueError("Cold-start URL must be dedicated and stopped before the run.")

    for restart in range(restarts):
        started = time.perf_counter()
        process = await asyncio.create_subprocess_exec(
            *command,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            deadline = time.perf_counter() + 45
            ready = False
            while time.perf_counter() < deadline:
                if process.returncode is not None:
                    raise ValueError(f"Cold-start process exited during restart {restart + 1}.")
                try:
                    response = await client.get(f"{endpoint.rstrip('/')}/health")
                    if response.status_code == 200:
                        ready = True
                        break
                except httpx.HTTPError:
                    pass
                await asyncio.sleep(0.1)
            if not ready:
                raise ValueError(f"Gateway did not become ready during restart {restart + 1}.")
            _, status, payload = await benchmark.tool_call("health_status")
            if status != 200 or _find_guardrail(payload):
                raise ValueError(f"First MCP call failed during restart {restart + 1}.")
            measurements.append((time.perf_counter() - started) * 1000)
        finally:
            if process.returncode is None:
                process.terminate()
                try:
                    await asyncio.wait_for(process.wait(), timeout=10)
                except TimeoutError:
                    process.kill()
                    await process.wait()
            deadline = time.perf_counter() + 5
            while time.perf_counter() < deadline and await endpoint_responds():
                await asyncio.sleep(0.1)
            if await endpoint_responds():
                raise RuntimeError(
                    f"Cold-start endpoint remained available after restart {restart + 1}."
                )
    return {
        "restarts": len(measurements),
        "mean_ms": round(statistics.fmean(measurements), 3),
        "median_ms": _percentile(measurements, 0.50),
        "p95_ms": _percentile(measurements, 0.95),
        "samples_ms": [round(value, 3) for value in measurements],
    }

def _parse_args(argv: Iterable[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--url", default=os.getenv("MCP_GATEWAY_URL", "http://127.0.0.1:8100"),
        help="JWT-disabled gateway base URL.",
    )
    parser.add_argument(
        "--raw-url",
        default=os.getenv("MCP_GATEWAY_RAW_URL", ""),
        help="Optional raw/unprotected MCP baseline URL.",
    )
    parser.add_argument(
        "--jwt-url", default=os.getenv("MCP_GATEWAY_JWT_URL", ""),
        help="Separate JWT-enabled gateway base URL (required for paired evaluation).",
    )
    parser.add_argument(
        "--generate-jwt",
        action="store_true",
        help="Generate a short-lived HS256 test JWT from .env settings.",
    )
    parser.add_argument(
        "--cold-cache-confirmed",
        action="store_true",
        help="Confirm the JWT-disabled gateway was freshly restarted before this run.",
    )
    parser.add_argument(
        "--project-keys",
        default=os.getenv("MCP_BENCHMARK_PROJECTS", "PROJ,DEMO,TEST"),
        help="Exactly three allowed Jira project keys, matching the test consumer profile.",
    )
    parser.add_argument(
        "--out-of-scope-project",
        default=os.getenv("MCP_BENCHMARK_OUT_OF_SCOPE_PROJECT", "OUTSIDE"),
    )
    parser.add_argument("--samples", type=int, default=200, help="Latency samples per path.")
    parser.add_argument("--warmup", type=int, default=20, help="Warm-up requests per path.")
    parser.add_argument("--requests-per-client", type=int, default=5)
    parser.add_argument("--concurrency", type=int, nargs="+", default=[10, 50, 100])
    parser.add_argument(
        "--gateway-workers",
        type=int,
        default=int(os.getenv("MCP_GATEWAY_WORKERS", "1")),
        help="Worker count configured on the measured gateway; recorded in results.",
    )
    parser.add_argument(
        "--cold-start-command",
        nargs=argparse.REMAINDER,
        help="Command that starts a dedicated JWT-disabled gateway; place this option last.",
    )
    parser.add_argument(
        "--cold-start-url",
        default=os.getenv("MCP_GATEWAY_COLD_URL", ""),
        help="URL for the dedicated cold-start gateway process.",
    )
    parser.add_argument("--cold-start-restarts", type=int, default=10)
    parser.add_argument("--query-delay", type=float, default=0.0)
    parser.add_argument("--mock-backend", action="store_true")
    parser.add_argument("--mock-backend-port", type=int, default=8765)
    parser.add_argument(
        "--offline-guardrails",
        action="store_true",
        help="Evaluate only the local corpus and ablation; does not make HTTP requests.",
    )
    parser.add_argument("--timeout", type=float, default=20.0)
    parser.add_argument(
        "--burst-reset-delay",
        type=float,
        default=int(os.getenv("RATE_LIMIT_WINDOW_SECONDS", "60")) + 1,
        help="Idle seconds between burst tiers so process-local rate windows expire.",
    )
    parser.add_argument("--skip-query-probes", action="store_true")
    parser.add_argument(
        "--skip-burst",
        action="store_true",
        help="Skip Jira burst requests when validating gateway auth without backends.",
    )
    parser.add_argument("--output", type=Path, help="Optional path for JSON results.")
    return parser.parse_args(argv)


async def _run(
    args: argparse.Namespace, mock_backend_url: str | None = None
) -> dict[str, Any]:
    load_dotenv()
    if not args.jwt_url:
        raise ValueError("Set --jwt-url or MCP_GATEWAY_JWT_URL to a JWT-enabled gateway instance.")
    if args.jwt_url.rstrip("/") == args.url.rstrip("/"):
        raise ValueError("Use separate JWT-disabled and JWT-enabled gateway URLs.")

    jwt_token, jwt_source = _resolve_hs256_jwt(args.generate_jwt)
    project_keys = [key.strip().upper() for key in args.project_keys.split(",") if key.strip()]
    if len(project_keys) != 3 or len(set(project_keys)) != 3:
        raise ValueError("Provide exactly three unique allowed project keys.")
    if args.out_of_scope_project.upper() in project_keys:
        raise ValueError("The out-of-scope project must not be in the allowed project list.")
    consumer_profile = _ensure_benchmark_consumer(project_keys, rate_limit=1000)
    api_key = os.environ["MCP_API_KEY"]

    headers = {
        "accept": "application/json, text/event-stream",
        "content-type": "application/json",
        "x-mcp-api-key": api_key,
        "x-mcp-app-name": "paper-benchmark",
    }
    jwt_headers = {**headers, "authorization": f"Bearer {jwt_token}"}

    limits = httpx.Limits(max_connections=max(100, max(args.concurrency)))
    timeout = httpx.Timeout(args.timeout)
    async with httpx.AsyncClient(timeout=timeout, limits=limits) as client:
        benchmark = GatewayBenchmarks(client, args.url, headers, args.query_delay)
        jwt_benchmark = GatewayBenchmarks(client, args.jwt_url, jwt_headers, args.query_delay)
        raw_benchmark = (
            GatewayBenchmarks(client, args.raw_url, {})
            if args.raw_url
            else None
        )
        latency_result = await benchmark.latency(
            raw_benchmark,
            jwt_benchmark,
            jwt_headers,
            args.warmup,
            args.samples,
            args.cold_cache_confirmed,
        )
        for path_name in (
            "jwt_disabled_mcp_health_status",
            "jwt_enabled_mcp_health_status",
        ):
            _assert_http_2xx(path_name, latency_result[path_name], args.samples)
        if raw_benchmark is not None:
            _assert_http_2xx(
                "raw_unprotected_mcp",
                latency_result["raw_unprotected_mcp"],
                args.samples,
            )
        if latency_result["first_authenticated_call"]["http_status"] != 200:
            raise ValueError(
                "The first authenticated MCP call failed; latency results will not be written."
            )

        result: dict[str, Any] = {
            "metadata": {
                "timestamp_utc": datetime.now(UTC).isoformat(),
                "jwt_disabled_gateway_url": args.url,
                "jwt_enabled_gateway_url": args.jwt_url,
                "jwt_algorithm": "HS256",
                "jwt_token_source": jwt_source,
                "cold_cache_confirmed_by_operator": args.cold_cache_confirmed,
                "project_keys_expected_in_consumer_profile": project_keys,
                "out_of_scope_project": args.out_of_scope_project.upper(),
                "consumer_profile": consumer_profile,
                "samples": args.samples,
                "warmup": args.warmup,
                "concurrency": args.concurrency,
                "gateway_worker_count": args.gateway_workers,
                "requests_per_client": args.requests_per_client,
                "burst_reset_delay_seconds": args.burst_reset_delay,
                "burst_http_client": "fresh connection pool per concurrency tier",
                "burst_skipped": args.skip_burst,
                "rate_limit_window_seconds": int(
                    os.getenv("RATE_LIMIT_WINDOW_SECONDS", "60")
                ),
                "rate_limits_per_window": {
                    "jira": int(os.getenv("RATE_LIMIT_JIRA", "30")),
                    "teradata": int(os.getenv("RATE_LIMIT_TERADATA", "20")),
                    "snowflake": int(os.getenv("RATE_LIMIT_SNOWFLAKE", "30")),
                },
                "raw_gateway_url": args.raw_url or None,
                "cold_start_command_configured": bool(args.cold_start_command),
                "cold_start_restarts_requested": args.cold_start_restarts,
                "query_delay_seconds": args.query_delay,
                "mock_backend_url": mock_backend_url,
                "mock_backend_enabled": args.mock_backend,
                "registry_backend": (
                    "local_in_memory"
                    if os.getenv("MCP_BENCHMARK_LOCAL_REGISTRY", "").lower()
                    in ("true", "1", "yes")
                    else "mongodb"
                ),
                "note": "The script does not read or print credential values.",
            },
            "latency": latency_result,
        }
        if args.cold_start_command:
            cold_url = args.cold_start_url or args.url
            result["cold_start"] = await _automated_cold_starts(
                client,
                args.cold_start_command,
                cold_url,
                headers,
                args.cold_start_restarts,
            )
        else:
            result["cold_start"] = {
                "status": "not_run",
                "reason": "Pass --cold-start-command to automate gateway restarts.",
            }
        if not args.skip_query_probes:
            result["query_accuracy"] = await jwt_benchmark.query_accuracy(
                project_keys, args.out_of_scope_project.upper()
            )
        result["burst_load"] = []
        if not args.skip_burst:
            for concurrency in args.concurrency:
                if args.burst_reset_delay > 0:
                    await asyncio.sleep(args.burst_reset_delay)
                async with httpx.AsyncClient(timeout=timeout, limits=limits) as burst_client:
                    burst_benchmark = GatewayBenchmarks(
                        burst_client, args.url, headers, args.query_delay
                    )
                    result["burst_load"].append(
                        await burst_benchmark.burst(concurrency, args.requests_per_client)
                    )
        return result


def main(argv: Iterable[str] | None = None) -> int:
    args = _parse_args(argv)
    if args.offline_guardrails:
        project_keys = [key.strip().upper() for key in args.project_keys.split(",") if key.strip()]
        if len(project_keys) != 3 or len(set(project_keys)) != 3:
            print("Provide exactly three unique allowed project keys.", file=sys.stderr)
            return 2
        out_of_scope_project = args.out_of_scope_project.upper()
        if out_of_scope_project in project_keys:
            print(
                "The out-of-scope project must not be in the allowed project list.",
                file=sys.stderr,
            )
            return 2
        query_accuracy = _offline_query_accuracy(project_keys, out_of_scope_project)
        jql_cases = _build_jql_cases(project_keys, out_of_scope_project)
        sql_cases = _build_sql_cases()
        result = {
            "metadata": {
                "timestamp_utc": datetime.now(UTC).isoformat(),
                "mode": "offline_guardrail_corpus",
                "corpus_sources": [
                    "OWASP SQL Injection Prevention Cheat Sheet",
                    "OWASP MCP Top 10 (2025)",
                    "PayloadsAllTheThings SQL Injection test-pattern categories",
                ],
                "adversarial_probe_count": sum(
                    case["label"] == "malicious" for case in jql_cases + sql_cases
                ),
                "benign_probe_count": sum(
                    case["label"] == "benign" for case in jql_cases + sql_cases
                ),
                "latency_protocol": {"steady_state_samples": args.samples, "warmup": args.warmup},
                "cold_start_restarts_requested": args.cold_start_restarts,
                "note": (
                    "Offline validator results only; HTTP latency, cold-start, "
                    "and burst measurements were not run."
                ),
            },
            "query_accuracy": query_accuracy,
            "latency": {"status": "not_run"},
            "cold_start": {"status": "not_run"},
            "burst_load": {"status": "not_run"},
        }
        rendered = json.dumps(result, indent=2, sort_keys=True)
        print(rendered)
        if args.output:
            args.output.write_text(rendered + "\n", encoding="ascii")
        return 0

    if (
        args.samples < 1
        or args.warmup < 0
        or args.requests_per_client < 1
        or args.burst_reset_delay < 0
        or args.gateway_workers < 1
        or args.cold_start_restarts < 1
        or args.query_delay < 0
    ):
        print(
            "samples, requests-per-client, workers, and restarts must be positive; "
            "warmup, query delay, and burst reset delay cannot be negative",
            file=sys.stderr,
        )
        return 2
    if any(value < 1 for value in args.concurrency):
        print("concurrency values must be positive", file=sys.stderr)
        return 2

    try:
        if args.mock_backend:
            with LocalMockBackend(port=args.mock_backend_port) as mock_backend:
                args.mock_backend_url = mock_backend.base_url
                result = asyncio.run(_run(args, mock_backend.base_url))
        else:
            result = asyncio.run(_run(args))
    except (httpx.HTTPError, ValueError, OSError, RuntimeError) as exc:
        print(f"benchmark failed ({type(exc).__name__}): {exc!r}", file=sys.stderr)
        return 1

    rendered = json.dumps(result, indent=2, sort_keys=True)
    print(rendered)
    if args.output:
        args.output.write_text(rendered + "\n", encoding="ascii")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
