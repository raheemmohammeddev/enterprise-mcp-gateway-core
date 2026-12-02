# Model Context Protocol Gateway Core

A Starlette and FastMCP gateway for governed access to Jira, Neo4j, Teradata, and Snowflake tools. Jira is accessed through its REST API; the gateway exposes MCP Streamable HTTP and REST health/API endpoints. It provides API-key/JWT authentication, consumer-scoped tool and project permissions, query guardrails, sliding-window rate limits, credential encryption, and sanitized audit records.

## Capabilities

| Area | Implementation |
|---|---|
| MCP tools | 14: health, Jira (4), Neo4j (3), Teradata (3), Snowflake (3) |
| Backend interfaces | Jira REST API, Neo4j, Teradata, Snowflake; gateway REST endpoints |
| Authentication | API key with optional/required JWT, signed IDE token, loopback-only legacy mode |
| Authorization | Consumer tool lists, project scopes, and write-group checks |
| Query validation | JQL patterns and read-only SQL checks for Teradata and Snowflake |
| Rate limiting | Per-consumer and per-tool-group sliding windows |
| Audit | Jira, generic tool, and access-event pipelines with recursive redaction |
| Secret storage | Optional AWS KMS envelope encryption using AES-256-GCM |
| MCP resources/prompts | Neo4j schema resource and Cypher guidance prompt when Neo4j is enabled |

## Request Path

```text
Client
  -> Pure-ASGI AuthMiddleware
  -> Guardrail pipeline
  -> Consumer and tool-group rate limits
  -> Jira / Neo4j / Teradata / Snowflake adapter
  -> Sanitized audit collections in DocumentDB

Credential storage -> AWS KMS envelope encryption
```

The ASGI middleware streams request and response messages without buffering the MCP response body. Public health and dashboard paths bypass authentication; other HTTP MCP requests require a registered API key or an accepted IDE token.

## Local Development

Prerequisites: Python 3.11+, Docker Desktop, and Docker Compose.

```powershell
Copy-Item .env.example .env
```

For the bundled local MongoDB, replace the example `DOCDB_PASSWORD` with a local-only value, set `DOCDB_TLS_ENABLED=false` in `.env`, then start the services:

```powershell
docker compose up -d
```

Create and activate a virtual environment, install dependencies, and run tests:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m pip install -e ".[dev]"
python -m pytest tests -q
```

The local Compose stack includes the gateway, MongoDB, and Redis. Jira and Teradata endpoints are not bundled; Snowflake tools need valid connection settings. The default Jira URL is a placeholder.

## Authentication

Mode 1 uses `X-MCP-API-Key` and, when configured for the consumer type, `Authorization: Bearer <JWT>`. Verified claims override header-declared identity. Mode 2 accepts a gateway-signed token from an IDE client. Mode 3 is an explicit local-development exception requiring disabled IDE RBAC, an opt-in flag, and an unproxied loopback connection.

JWT validation requires a configured issuer. When audience verification is enabled, an audience must also be configured. Algorithm lists must use one signing-key family.

## Sample Authorization Groups

The default write groups are `mcp-admins` and `mcp-developers`. Example role names for consumer configuration are `mcp-admins`, `mcp-developers`, `mcp-readers`, and `mcp-supervisors`. These are sample names; deployments define their own groups and scopes.

## Guardrails and Limits

The guardrail pipeline checks tool activation, tool authorization, user write authorization, write attribution, JQL validation, warehouse SQL validation, project scope, and write rate. SQL checks permit one `SELECT` or `WITH` statement, reject blocked DDL/DML keywords and semicolons, and enforce a length bound. JQL checks are pattern-based and project extraction is intentionally simple; backend permissions remain required.

Rate counters are held in process memory. Limits apply independently per gateway process and do not form a cluster-wide quota across replicas. The tool-activation hook currently allows by default; deployments requiring runtime disablement must connect the hook to their registry.

## Environment Settings

| Variable | Default | Description |
|---|---|---|
| `MCP_SERVER_PORT` | `8100` | HTTP listener port |
| `DOCDB_HOST` | `localhost` | Document database host |
| `DOCDB_DATABASE` | `ENTERPRISE_MCP_GATEWAY` | Database name |
| `DOCDB_TLS_ENABLED` | `true` | TLS verification; disable only for local plaintext MongoDB |
| `JWT_AUTH_ENABLED` | `false` | Enable service-consumer JWT validation |
| `JWT_SECRET` | empty | JWT signing and verification secret |
| `JWT_ISSUER` | empty | Required expected issuer |
| `JWT_AUDIENCE` | empty | Expected audience when `JWT_VERIFY_AUD=true` |
| `JWT_ALGORITHMS` | `HS512` | Accepted signing algorithms from one key family |
| `WRITE_AD_GROUPS` | `mcp-admins,mcp-developers` | Groups permitted to perform configured AI-agent writes |
| `RATE_LIMIT_WINDOW_SECONDS` | `60` | Sliding-window duration |
| `RATE_LIMIT_JIRA` | `30` | Jira calls per process and window |
| `RATE_LIMIT_TERADATA` | `20` | Teradata calls per process and window |
| `RATE_LIMIT_SNOWFLAKE` | `30` | Snowflake calls per process and window |
| `RATE_LIMIT_BACKEND` | `memory` | `memory` or optional shared `redis` backend |
| `TOOL_REGISTRY_FAIL_CLOSED` | `true` | Deny tools absent from or unverifiable in the registry |
| `STRICT_AUDIT_MODE` | `false` | Raise when audit persistence fails |
| `SQL_ALLOWED_TABLES` | empty | Comma-separated SQL table allowlist |
| `SQL_ALLOWED_IDENTIFIERS` | empty | Comma-separated SQL column allowlist |
| `SNOWFLAKE_ENABLED` | `true` | Register Snowflake tools |
| `JIRA_BASE_URL` | `http://127.0.0.1:8765` | Jira REST API or local benchmark mock URL |
| `JIRA_PAT` | empty | Jira bearer token |
| `SNOWFLAKE_ACCOUNT` | empty | Account identifier |
| `SNOWFLAKE_USER` | empty | Service user |
| `SNOWFLAKE_PASSWORD` | empty | Service credential |
| `SNOWFLAKE_WAREHOUSE` | empty | Default warehouse |
| `SNOWFLAKE_DATABASE` | empty | Default database |
| `SNOWFLAKE_SCHEMA` | empty | Default schema |
| `SNOWFLAKE_ROLE` | empty | Optional execution role |
| `ENCRYPTION_ENABLED` | `false` | Enable KMS envelope encryption |
| `KMS_KEY_ID` | `alias/enterprise-mcp-gateway-tokens` | KMS key identifier |

## Benchmarking

The benchmark harness defaults to 200 steady-state samples after 20 warm-ups, builds 123 JQL and 130 SQL probes, computes TP/FN/FP/TN and stage ablation, and supports a local HTTP mock. An offline validator-only run needs no database or gateway:

```powershell
.\.venv\Scripts\python.exe scripts\run_paper_benchmarks.py `
  --offline-guardrails `
  --output paper-benchmarks.json
```

End-to-end runs use separate raw, JWT-disabled, and JWT-enabled MCP URLs. By default, the harness creates or reuses a `paper-benchmark` consumer and active tool records in the configured local database. For an isolated benchmark without MongoDB, set `MCP_BENCHMARK_LOCAL_REGISTRY=true` before starting the gateway processes and the harness, and launch the gateways with `benchmarks.local_benchmark_apps:gateway_app --factory`. This benchmark-only adapter seeds process-local consumer and tool records; it does not change production registry behavior. Set `JIRA_BASE_URL=http://127.0.0.1:8765` and `TERADATA_MCP_URL=http://127.0.0.1:8765/mcp` before starting gateway processes; `--mock-backend` runs the deterministic mock on that port for the duration of the benchmark.

Use separate gateway instances for the JWT-disabled and JWT-enabled paths. Start each measured gateway with the worker count you intend to report (for example `--workers 4`); the app CLI and Uvicorn factory mode support multiple workers. Configure the JWT instance with `JWT_AUTH_ENABLED=true`, `JWT_ALGORITHMS=HS256`, and `JWT_REQUIRED_CONSUMER_TYPES=rest-api`.

```powershell
.\.venv\Scripts\python.exe scripts\run_paper_benchmarks.py `
  --url http://127.0.0.1:8100 `
  --raw-url http://127.0.0.1:8102 `
  --jwt-url http://127.0.0.1:8101 `
  --generate-jwt `
  --cold-start-url http://127.0.0.1:8103 `
  --cold-start-restarts 10 `
  --gateway-workers 4 `
  --requests-per-client 1 `
  --concurrency 10 50 100 `
  --burst-reset-delay 1 `
  --timeout 60 `
  --mock-backend `
  --output paper-benchmarks.json `
  --cold-start-command .\.venv\Scripts\python.exe -m uvicorn benchmarks.local_benchmark_apps:gateway_app --factory --host 127.0.0.1 --port 8103 --workers 1
```

The cold-start command option consumes the remainder of the command line, so keep it last. It must target a dedicated port that is not already in use; the harness starts and stops it ten times. Use one worker for the cold-start command on Windows so termination leaves no worker subprocesses behind. Use `--skip-query-probes` and `--skip-burst` for an authentication-only smoke check. Burst tiers use a fresh HTTP connection pool per tier. Redis cluster-wide limit tests require `pip install .[redis]` and `RATE_LIMIT_BACKEND=redis`.

See [docs/Gateway_MCP_Technical_Paper.md](docs/Gateway_MCP_Technical_Paper.md) for the architecture and evaluation framework.
