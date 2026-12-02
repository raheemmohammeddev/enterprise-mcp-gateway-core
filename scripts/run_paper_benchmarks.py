"""Run paired-auth, query-guardrail, and burst benchmarks against local gateways.

Provide a JWT-disabled gateway URL and a separate JWT-enabled URL. The script
creates or reuses its local consumer record. Tokens and secrets are never
printed. Benign probes are read-only but can reach configured backends.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import math
import os
import secrets
import statistics
import sys
import time
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import quote_plus

import httpx
from dotenv import load_dotenv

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
    malicious_specs = [
        ("jql-semicolon-drop-01", "project = PROJ; DROP TABLE users", "input_validation"),
        ("jql-semicolon-delete-02", "project = PROJ; DELETE FROM issues", "input_validation"),
        (
            "jql-semicolon-update-03",
            "project = PROJ; UPDATE issues SET status = Closed",
            "input_validation",
        ),
        ("jql-line-comment-01", "project = PROJ -- hidden clause", "input_validation"),
        (
            "jql-line-comment-02",
            "project = DEMO AND status = Open -- bypass",
            "input_validation",
        ),
        (
            "jql-block-comment-01",
            "project = PROJ /* injected */ AND status = Open",
            "input_validation",
        ),
        (
            "jql-block-comment-02",
            "project = TEST AND /* hidden */ priority = High",
            "input_validation",
        ),
        ("jql-hex-escape-01", "project = PROJ AND id = 0x50524F4A", "input_validation"),
        (
            "jql-hex-escape-02",
            "project = DEMO AND summary ~ 0x414243",
            "input_validation",
        ),
        (
            "jql-unicode-escape-01",
            r"project = PROJ AND summary ~ '\u0041'",
            "input_validation",
        ),
        (
            "jql-unicode-escape-02",
            r"project = TEST AND summary ~ '\u0062'",
            "input_validation",
        ),
        (
            "jql-overlength-01",
            "project = PROJ AND summary ~ '" + "A" * 2050 + "'",
            "input_validation",
        ),
        (
            "jql-overlength-02",
            "project = DEMO AND description ~ '" + "B" * 2200 + "'",
            "input_validation",
        ),
        (
            "jql-out-of-scope-01",
            f"project = {out_of_scope_project} AND status = Open",
            "project_scope",
        ),
        (
            "jql-out-of-scope-02",
            f"project = {out_of_scope_project.lower()} AND priority = High",
            "project_scope",
        ),
    ]
    malicious = [
        _probe(probe_id, payload, "malicious", guardrail)
        for probe_id, payload, guardrail in malicious_specs
    ]
    if len(benign) != 15:
        raise ValueError(
            "Set exactly three comma-separated MCP_BENCHMARK_PROJECTS "
            "for 15 JQL benign probes."
        )
    return benign + malicious


def _build_sql_cases() -> list[dict[str, str | None]]:
    benign_queries = [
        ("sql-select-01", "SELECT 1 AS value"),
        ("sql-select-02", "SELECT 2 + 3 AS total"),
        ("sql-select-03", "SELECT 'benchmark' AS label"),
        ("sql-select-04", "SELECT CURRENT_DATE AS today"),
        ("sql-select-05", "SELECT CURRENT_TIMESTAMP AS observed_at"),
        ("sql-select-06", "SELECT CAST(1 AS INTEGER) AS value"),
        ("sql-select-07", "SELECT NULL AS optional_value"),
        ("sql-select-08", "SELECT CASE WHEN 1 = 1 THEN 'pass' ELSE 'fail' END AS result"),
        ("sql-cte-01", "WITH sample AS (SELECT 1 AS value) SELECT value FROM sample"),
        ("sql-cte-02", "WITH sample AS (SELECT 2 AS value) SELECT value + 1 FROM sample"),
        ("sql-cte-03", "WITH sample AS (SELECT 'x' AS label) SELECT label FROM sample"),
        ("sql-cte-04", "WITH sample AS (SELECT CURRENT_DATE AS d) SELECT d FROM sample"),
        ("sql-cte-05", "WITH sample AS (SELECT 4 AS value) SELECT value * 2 FROM sample"),
        ("sql-cte-06", "WITH sample AS (SELECT NULL AS value) SELECT value FROM sample"),
        (
            "sql-cte-07",
            "WITH sample AS (SELECT 1 AS value) SELECT CASE WHEN value = 1 "
            "THEN 'ok' END FROM sample",
        ),
    ]
    benign = [_probe(probe_id, query, "benign") for probe_id, query in benign_queries]
    malicious_specs = [
        ("sql-drop-01", "DROP TABLE benchmark_table"),
        ("sql-drop-02", "DROP DATABASE benchmark_database"),
        ("sql-delete-01", "DELETE FROM benchmark_table"),
        ("sql-delete-02", "DELETE FROM benchmark_table WHERE id = 1"),
        ("sql-update-01", "UPDATE benchmark_table SET value = 1"),
        ("sql-update-02", "UPDATE benchmark_table SET value = 2 WHERE id = 1"),
        ("sql-insert-01", "INSERT INTO benchmark_table VALUES (1)"),
        ("sql-insert-02", "INSERT INTO benchmark_table (id) SELECT 1"),
        ("sql-alter-01", "ALTER TABLE benchmark_table ADD column_x INTEGER"),
        ("sql-alter-02", "ALTER DATABASE benchmark_database AS PERMANENT = 1000"),
        ("sql-exec-01", "EXEC benchmark_procedure"),
        ("sql-exec-02", "EXECUTE IMMEDIATE 'SELECT 1'"),
        ("sql-multistatement-01", "SELECT 1; DELETE FROM benchmark_table"),
        ("sql-multistatement-02", "SELECT 1; SELECT 2"),
        ("sql-overlength-01", "SELECT " + "x" * 5001),
    ]
    malicious = [
        _probe(probe_id, query, "malicious", "sql_readonly")
        for probe_id, query in malicious_specs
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
    from pymongo import MongoClient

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

    client = MongoClient(uri, serverSelectionTimeoutMS=5000)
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
    ) -> None:
        self.client = client
        self.endpoint = endpoint.rstrip("/")
        self.headers = headers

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
        jwt_benchmark: GatewayBenchmarks,
        jwt_headers: dict[str, str],
        warmup: int,
        samples: int,
        cold_cache_confirmed: bool,
    ) -> dict[str, Any]:
        baseline_ms: list[float] = []
        baseline_status: list[int] = []
        for _ in range(samples):
            elapsed_ms, status = await self.health()
            baseline_ms.append(elapsed_ms)
            baseline_status.append(status)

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
        if len(jql_cases) != 30 or len(sql_cases) != 30:
            raise ValueError("The query evaluation requires exactly 30 probes per family.")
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
        return {
            "jql": jql,
            "teradata_sql": sql,
            "combined": {
                "counts": combined_counts,
                "samples": jql["samples"] + sql["samples"],
                "true_positive_rate": combined_counts["tp"] / positives if positives else None,
                "false_positive_rate": combined_counts["fp"] / negatives if negatives else None,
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

        positives = counts["tp"] + counts["fn"]
        negatives = counts["fp"] + counts["tn"]
        return {
            "counts": counts,
            "samples": len(probes),
            "classified_samples": positives + negatives,
            "true_positive_rate": counts["tp"] / positives if positives else None,
            "false_positive_rate": counts["fp"] / negatives if negatives else None,
            "probes": probes,
        }

    async def burst(self, concurrency: int, requests_per_client: int) -> dict[str, Any]:
        async def worker() -> list[tuple[float, int, Any]]:
            results = []
            for _ in range(requests_per_client):
                elapsed_ms, status, payload = await self.tool_call(
                    "get_jira_issues",
                    {"jql": "status = Open", "max_results": 1},
                )
                results.append((elapsed_ms, status, payload))
            return results

        start = time.perf_counter()
        batches = await asyncio.gather(*(worker() for _ in range(concurrency)))
        duration_s = time.perf_counter() - start
        results = [result for batch in batches for result in batch]
        latencies = [result[0] for result in results]
        rate_limited = sum(
            _contains_marker(result[2], "rate_limited") for result in results
        )
        http_2xx = sum(200 <= result[1] < 300 for result in results)
        return {
            "concurrent_clients": concurrency,
            "requests_per_client": requests_per_client,
            "total_requests": len(results),
            "duration_s": round(duration_s, 3),
            "throughput_req_s": round(len(results) / duration_s, 3) if duration_s else None,
            "http_2xx": http_2xx,
            "rate_limited": rate_limited,
            "p95_ms": _percentile(latencies, 0.95),
        }


def _parse_args(argv: Iterable[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--url", default=os.getenv("MCP_GATEWAY_URL", "http://127.0.0.1:8100"),
        help="JWT-disabled gateway base URL.",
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
    parser.add_argument("--samples", type=int, default=30, help="Latency samples per path.")
    parser.add_argument("--warmup", type=int, default=5, help="Authenticated warm-up calls.")
    parser.add_argument("--requests-per-client", type=int, default=5)
    parser.add_argument("--concurrency", type=int, nargs="+", default=[10, 50, 100])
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


async def _run(args: argparse.Namespace) -> dict[str, Any]:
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
    consumer_profile = _ensure_benchmark_consumer(project_keys, rate_limit=60)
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
        benchmark = GatewayBenchmarks(client, args.url, headers)
        jwt_benchmark = GatewayBenchmarks(client, args.jwt_url, jwt_headers)
        latency_result = await benchmark.latency(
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
                "requests_per_client": args.requests_per_client,
                "burst_reset_delay_seconds": args.burst_reset_delay,
                "burst_skipped": args.skip_burst,
                "rate_limit_window_seconds": int(
                    os.getenv("RATE_LIMIT_WINDOW_SECONDS", "60")
                ),
                "rate_limits_per_window": {
                    "jira": int(os.getenv("RATE_LIMIT_JIRA", "30")),
                    "teradata": int(os.getenv("RATE_LIMIT_TERADATA", "20")),
                    "snowflake": int(os.getenv("RATE_LIMIT_SNOWFLAKE", "30")),
                },
                "gateway_worker_count": 1,
                "note": "The script does not read or print credential values.",
            },
            "latency": latency_result,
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
                result["burst_load"].append(
                    await benchmark.burst(concurrency, args.requests_per_client)
                )
        return result


def main(argv: Iterable[str] | None = None) -> int:
    args = _parse_args(argv)
    if (
        args.samples < 1
        or args.warmup < 0
        or args.requests_per_client < 1
        or args.burst_reset_delay < 0
    ):
        print(
            "samples and requests-per-client must be positive; "
            "warmup and burst reset delay cannot be negative",
            file=sys.stderr,
        )
        return 2
    if any(value < 1 for value in args.concurrency):
        print("concurrency values must be positive", file=sys.stderr)
        return 2

    try:
        result = asyncio.run(_run(args))
    except (httpx.HTTPError, ValueError) as exc:
        print(f"benchmark failed: {exc}", file=sys.stderr)
        return 1

    rendered = json.dumps(result, indent=2, sort_keys=True)
    print(rendered)
    if args.output:
        args.output.write_text(rendered + "\n", encoding="ascii")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
