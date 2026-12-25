# Model Context Protocol Gateway Core

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.24765692.svg)](https://doi.org/10.5281/zenodo.24765692)
[![SSRN](https://img.shields.io/badge/SSRN-Abstract%207779238-blue)](https://papers.ssrn.com/sol3/papers.cfm?abstract_id=7779238)
[![ORCID](https://img.shields.io/badge/ORCID-0009--0009--1265--5921-a6ce39)](https://orcid.org/0009-0009-1265-5921)
[![License: CC BY 4.0](https://img.shields.io/badge/Paper%20License-CC%20BY%204.0-lightgrey.svg)](https://creativecommons.org/licenses/by/4.0/)

A Starlette and FastMCP gateway for governed access to Jira, Neo4j, Teradata, and Snowflake tools. Jira is accessed through its REST API; the gateway exposes MCP Streamable HTTP and REST health/API endpoints. It provides API-key/JWT authentication, consumer-scoped tool and project permissions, query guardrails, sliding-window rate limits, credential encryption, and sanitized audit records.

> **Research Preprint:** Raheem Mohammed, *"Zero-Trust Governance for Multi-Tenant Model Context Protocol Gateways,"* December 2, 2026.  
> **Zenodo DOI:** [10.5281/zenodo.24765692](https://doi.org/10.5281/zenodo.24765692) | **SSRN:** [Abstract 7779238](https://papers.ssrn.com/sol3/papers.cfm?abstract_id=7779238)

## Capabilities

| Area | Implementation |
|---|---|
| MCP tools | 14: health, Jira (4), Neo4j (3), Teradata (3), Snowflake (3) |
| Backend interfaces | Jira REST API, Neo4j, Teradata, Snowflake; gateway REST endpoints |
| Authentication | API key with JWT required by default, signed IDE token, loopback-only legacy mode |
| Authorization | Consumer tool lists, project scopes, and write-group checks |
| Query validation | Bounded JQL lexical validation and `sqlglot` AST allowlist checks for Teradata and Snowflake |
| Rate limiting | Per-consumer and per-tool-group sliding windows (in-memory or atomic Redis sorted-set backend) |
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

Mode 1 requires `X-MCP-API-Key` and `Authorization: Bearer <JWT>` by default for every service consumer. Verified claims override header-declared identity. Set `JWT_REQUIRED=false` only for local development or isolated tests to allow API-key-only requests; set `JWT_REQUIRED_CONSUMER_TYPES` to retain requirements for selected consumer types during that opt-out. JWT validation remains enabled by default. Mode 2 accepts a gateway-signed token from an IDE client. Mode 3 is an explicit local-development exception requiring disabled IDE RBAC, an opt-in flag, and an unproxied loopback connection.

JWT validation requires a configured issuer. When audience verification is enabled, an audience must also be configured. Algorithm lists must use one signing-key family.

## Sample Authorization Groups

The default write groups are `mcp-admins` and `mcp-developers`. Example role names for consumer configuration are `mcp-admins`, `mcp-developers`, `mcp-readers`, and `mcp-supervisors`. These are sample names; deployments define their own groups and scopes.

## Guardrails and Limits

The guardrail pipeline enforces seven stages and eight concrete checks: tool authorization runs before tool availability, followed by user write authorization, write attribution, separate JQL and SQL validation checks, project scope, and write throttling. Warehouse SQL checks parse Teradata and Snowflake syntax via `sqlglot`, permit one `SELECT` or `WITH` statement, recognize query-local CTE aliases, reject blocked DDL/DML keywords and semicolons, and strictly enforce physical table and column allowlists (`SQL_ALLOWED_TABLES` and `SQL_ALLOWED_IDENTIFIERS`). Jira issue keys must match the strict project-key and numeric-suffix format. JQL checks use a bounded lexical validator and verify every positive project equality and `IN` list clause against authorized project scopes. Structural validation does not detect semantic prompt injection; backend permissions remain required.

Tool availability fails closed by default (`TOOL_REGISTRY_FAIL_CLOSED=true`) when a tool is absent from or unverifiable in the registry. Rate counters default to exact in-process sliding windows (`RATE_LIMIT_BACKEND=memory`) or can share state across replicas using an atomic Redis sorted-set backend (`RATE_LIMIT_BACKEND=redis`). Audit persistence supports configurable availability-first or strict (`STRICT_AUDIT_MODE=true`) enforcement.

## Environment Settings

| Variable | Default | Description |
|---|---|---|
| `MCP_SERVER_PORT` | `8100` | HTTP listener port |
| `DOCDB_HOST` | `localhost` | Document database host |
| `DOCDB_DATABASE` | `ENTERPRISE_MCP_GATEWAY` | Database name |
| `DOCDB_TLS_ENABLED` | `true` | TLS verification; disable only for local plaintext MongoDB |
| `JWT_AUTH_ENABLED` | `true` | Enable service-consumer JWT validation |
| `JWT_REQUIRED` | `true` | Require a bearer JWT for all Mode 1 service consumers; set `false` only for local development or isolated tests |
| `JWT_REQUIRED_CONSUMER_TYPES` | empty | Additional consumer types that require JWT when `JWT_REQUIRED=false` |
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

The benchmark harness defaults to 200 steady-state samples after 20 warm-ups, builds 123 JQL and 130 SQL probes, computes TP/FN/FP/TN and stage ablation, and supports a local HTTP mock. It captures OS/build, CPU, core count, RAM, Python, and exact benchmark dependency versions in `paper-benchmarks.json`. Existing stage ablation attributes JQL input validation, SQL AST validation, and project-scope enforcement; it is not a causal ablation of all eight guardrail checks. End-to-end runs also compare unmediated and fully mediated JQL/SQL calls at concurrent tiers, run a categorized guardrail efficacy matrix, warm up each burst tier before measurement, and measure dual-tenant contention for 60 seconds. The path-traversal probe is expected to be blocked by issue-key syntax validation; semantic prompt injection remains an explicit scope boundary. A local-registry gateway needs separate API keys for the benign and noisy tenants; generate both before starting the gateway workers so each worker seeds the same isolated records:

```powershell
$env:MCP_BENCHMARK_LOCAL_REGISTRY = "true"
$env:MCP_API_KEY = [guid]::NewGuid().ToString("N")
$env:MCP_BENCHMARK_NOISY_API_KEY = [guid]::NewGuid().ToString("N")
$env:MCP_BENCHMARK_NOISY_RATE_LIMIT = "5"
$env:RATE_LIMIT_JIRA = "1000"
$env:RATE_LIMIT_TERADATA = "1000"
$env:TERADATA_MCP_ENABLED = "true"
```

The memory limiter is process-local; use `RATE_LIMIT_BACKEND=redis` for distributed quotas. The noisy-neighbor report records which backend was active and does not treat prompt-injection or path-traversal payloads as defended unless a gateway check actually blocks them.

An offline validator-only run needs no database or gateway:

```powershell
.\.venv\Scripts\python.exe scripts\run_paper_benchmarks.py `
  --offline-guardrails `
  --json-out paper-benchmarks.json
```

`--json-out` writes sorted-key JSON and, by default, a same-basename Markdown summary. Override the latter with `--markdown-out`.

End-to-end runs use separate raw, JWT-disabled, and JWT-enabled MCP URLs. By default, the harness creates or reuses a `paper-benchmark` consumer and active tool records in the configured local database. For an isolated benchmark without MongoDB, set `MCP_BENCHMARK_LOCAL_REGISTRY=true` before starting the gateway processes and the harness, and launch the gateways with `benchmarks.local_benchmark_apps:gateway_app --factory`. This benchmark-only adapter seeds process-local consumer and tool records; it does not change production registry behavior. Set `JIRA_BASE_URL=http://127.0.0.1:8765` and `TERADATA_MCP_URL=http://127.0.0.1:8765/mcp` before starting gateway processes; `--mock-backend` runs the deterministic mock on that port for the duration of the benchmark.

Run the raw MCP baseline from the same local mock backend with:

```powershell
.\.venv\Scripts\python.exe -m uvicorn benchmarks.local_benchmark_apps:raw_mcp_app `
  --factory --host 127.0.0.1 --port 8102 --workers 4
```

It forwards Jira and Teradata tool calls directly to the mock without gateway middleware.

Use separate gateway instances for the JWT-disabled and JWT-enabled paths. Start each measured gateway with the worker count you intend to report (for example `--workers 4`); the app CLI and Uvicorn factory mode support multiple workers. Configure the JWT-disabled instance with the explicit local-benchmark opt-out `JWT_REQUIRED=false`. Configure the JWT instance with `JWT_AUTH_ENABLED=true`, `JWT_REQUIRED=true`, `JWT_ALGORITHMS=HS256`, and the required issuer and audience.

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
  --isolation-duration-seconds 60 `
  --noisy-concurrency 20 `
  --burst-reset-delay 1 `
  --timeout 60 `
  --mock-backend `
  --json-out paper-benchmarks.json `
  --markdown-out paper-benchmarks.md `
  --cold-start-command .\.venv\Scripts\python.exe -m uvicorn benchmarks.local_benchmark_apps:gateway_app --factory --host 127.0.0.1 --port 8103 --workers 1
```

The cold-start command option consumes the remainder of the command line, so keep it last. It must target a dedicated port that is not already in use; the harness starts and stops it ten times. Use one worker for the cold-start command on Windows so termination leaves no worker subprocesses behind. Use `--skip-query-probes`, `--skip-burst`, `--skip-control-plane`, and `--skip-noisy-neighbor` for an authentication-only smoke check. Burst tiers use a fresh HTTP connection pool per tier. Redis cluster-wide limit tests require `pip install .[redis]` and `RATE_LIMIT_BACKEND=redis`.

## Citation

Architecture, threat model, and empirical evaluation details are documented in [docs/Gateway_MCP_Technical_Paper.md](docs/Gateway_MCP_Technical_Paper.md) and published on [Zenodo](https://doi.org/10.5281/zenodo.24765692) and [SSRN](https://papers.ssrn.com/sol3/papers.cfm?abstract_id=7779238). If you reference this architecture or benchmark suite, please cite:

```bibtex
@misc{zerotrustgateway2026,
  author       = {Raheem Mohammed},
  title        = {Zero-Trust Governance for Multi-Tenant Model Context Protocol Gateways},
  year         = {2026},
  month        = dec,
  publisher    = {Zenodo},
  doi          = {10.5281/zenodo.24765692},
  url          = {https://doi.org/10.5281/zenodo.24765692},
  note         = {SSRN Abstract ID: 7779238; ORCID: 0009-0009-1265-5921}
}
```