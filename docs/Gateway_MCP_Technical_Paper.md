# Zero-Trust Governance for Multi-Tenant Model Context Protocol Gateways

**Author:** Raheem Mohammed
**Contact:** raheemmohammed.dev@gmail.com
**Date:** December 2026

## Abstract

Multi-tenant Model Context Protocol (MCP) deployments need application-level identity, tenant isolation, authorization, audit, and resource governance in addition to protocol transport. This paper presents a zero-trust gateway architecture that composes identity verification, role-based access control (RBAC), input validation, rate governance, credential protection, and sanitized audit in an ASGI request path. Its policy has seven stages and eight concrete checks: tool availability, tool authorization, user write authorization, write attribution, separate JQL and SQL validation checks, project scope, and write throttling. The warehouse SQL guardrail parses Teradata and Snowflake syntax with sqlglot and enforces configured table and column allowlists; JQL uses a bounded lexical validator and checks every positive project equality and list clause. Tool availability fails closed by default when its registry is absent or unavailable. Rate limiting uses an exact in-memory sliding window locally and an optional atomic Redis sorted-set backend for shared state. Audit persistence can be configured for strict or availability-first behavior. In the v1.2.0 HTTPX evaluation, 200 samples after 20 warm-ups measured median latency of 19.601 ms for unauthenticated health, 20.317 ms for raw MCP, 34.509 ms for the gateway without a JWT header, and 34.861 ms for the HS256 gateway; the first authenticated call took 459.548 ms with unverified cache state. Ten one-worker cold starts averaged 9157.788 ms. The 253-probe JQL/SQL corpus produced 133 true positives and 120 true negatives. A separate 12-probe matrix blocked five structural attacks, missed semantic prompt-injection text, and had no benign false positives. During 62.673 seconds of noisy-neighbor contention, benign requests had no errors or drops, but p99 latency increased from 1007.638 ms to 5732.196 ms. These single-host results are bounded evidence, not a production-scale or general attack-resistance claim.

**Keywords:** Model Context Protocol, zero trust, multi-tenancy, dynamic RBAC, AI agent security, guardrails, sliding-window rate limiting, audit logging

## 1. Introduction

The Model Context Protocol standardizes discovery and invocation of tools by model hosts, but application deployments must supply their own identity, authorization, and operational controls [1]. An enterprise gateway may expose a single interface to Jira project data, Neo4j graph queries, Teradata analytics, Snowflake warehouses, and REST services. These systems have different permission models, query languages, mutation risks, and availability limits. A compromised client, forged identity header, prompt-influenced tool argument, or overactive agent can therefore cross tenant boundaries, expose data, mutate records, or exhaust a shared backend unless controls are enforced at the gateway boundary.

Traditional API gateways provide useful routing, authentication, and traffic policies, but generally do not evaluate MCP tool identity together with tool arguments, user groups, project scope, and write attribution. LLM input/output filters address another part of the problem: harmful or policy-violating content can be detected, but content moderation does not establish tenant authorization. Zero-trust service identity and OAuth/JWT provide building blocks, yet they do not by themselves define per-tool policy or safe query handling. The system studied here composes these controls around MCP tool invocation rather than treating any one mechanism as sufficient.

The implementation is a Starlette ASGI application mounting a FastMCP Streamable HTTP endpoint. Its architectural contribution is a deterministic policy boundary between client identity and backend tool execution: authentication establishes caller context, RBAC supplies tenant and project scope, composable checks validate permissions and query arguments, and audit and encryption controls support accountability and credential protection. Section 6 specifies empirical evaluation across request latency, JQL and SQL injection classification, and concurrent throughput under rate limiting.

The paper makes four contributions:

1. It defines a gateway request model combining three authentication modes with tenant-scoped consumer, tool, project, and write permissions.
2. It formalizes a seven-stage, eight-check defense-in-depth policy, including bounded JQL token validation and dialect-aware Teradata/Snowflake SQL AST checks with allowlists.
3. It describes default fail-closed tool activation, configurable audit persistence behavior, and optional cluster-shared Redis rate state, while making their deployment assumptions explicit.
4. It provides a reproducible local corpus and HTTPX harness with paired raw-MCP and fully mediated JQL/SQL runs, a categorized efficacy matrix, and dual-tenant contention measurements. The v1.2.0 run measured four steady-state paths, 10 cold starts, and concurrency tiers of 10, 50, and 100 callers. The 253-probe query corpus had 100.0% TPR and 0.0% FPR; the separate 12-probe efficacy matrix recorded 5 TP, 1 FN, 0 FP, and 6 TN.

## 2. Related Work

### 2.1 MCP Threats, Mutable Tool Contracts, and Delegated Authority

The MCP specification defines tool discovery and invocation, but the security meaning of a tool description and the authorization boundary around its effects remain deployment responsibilities [1]. Invariant Labs' tool-poisoning analysis describes how instructions embedded in tool metadata can influence agent behavior; a related operational concern is a "rug pull," where a previously reviewed tool contract changes after installation [2]. The OWASP MCP Top 10 (2025) includes tool poisoning, scope creep, insufficient authorization, and audit gaps as distinct deployment risks [3]. Its scope-creep guidance is closely related to confused-deputy failures: an agent or shared service identity can exercise authority broader than the user's intent if identity, tool, and resource scopes are not bound together. These reports are practitioner threat analyses rather than evidence that syntactic filters can solve prompt injection. The gateway addresses authorization and bounded query syntax at invocation time; it does not verify tool-description provenance or detect arbitrary semantic prompt injection.

The MCP HTTP authorization specification defines an OAuth-based transport authorization flow and related discovery requirements [4]. This gateway's API-key/JWT and signed-token mechanisms bind a caller profile to an HTTP request, but the implementation is not an MCP OAuth authorization server and does not claim conformance to the specification. Deployments should treat protocol authorization, gateway RBAC, and backend-native permissions as separate layers.

### 2.2 Gateways, Proxies, and LLM Guardrails

Envoy offers extensible proxy filters [5], Kong provides plugin-oriented API gateway controls [6], and AWS API Gateway offers managed authentication and throttling [7]. Open-source MCP-specific gateways and proxies are also emerging; Docker's MCP Gateway documents centralized routing, server lifecycle, credentials, and isolation [8]. These systems provide useful protocol or infrastructure-level boundaries. This work focuses on a complementary application policy: MCP tool name, caller scope, project identifiers, write intent, and query arguments are evaluated together before backend dispatch. It is not a head-to-head performance comparison with those projects.

NeMo Guardrails presents programmable conversational rails [9], Llama Guard classifies prompts and responses [10], and the OWASP Top 10 for LLM Applications documents prompt-injection and insecure-output risks [11]. Those approaches operate primarily on model inputs, outputs, or conversation policy. The gateway's query and scope checks are deterministic controls at tool-call time; they do not detect general semantic prompt injection and do not replace model-facing safeguards.

### 2.3 Zero-Trust Workload Identity and Authorization

NIST's zero-trust architecture rejects implicit trust based on network location [12]. SPIFFE defines workload identity primitives [13]. OAuth 2.0 and JWT define authorization delegation and signed claim formats [14], [15], while NIST's microservices access-control guidance motivates policy enforcement at distributed service boundaries [16]. These standards provide identity and authorization building blocks but do not prescribe this system's per-tool and per-project policy. This gateway combines token verification with a consumer profile and tool-level checks; it does not implement SPIFFE identity or a general policy decision point.

### 2.4 Comparative Feature Matrix

| Capability | MCP base [1], [4] | General API gateway [5]-[7] | MCP proxy/gateway [8] | LLM guardrails [9]-[11] | This gateway |
|---|---|---|---|---|---|
| MCP protocol handling | Native | Proxy-dependent | Native | No | FastMCP endpoint |
| Caller authentication | Transport/deployment-defined | Commonly supported | Product-dependent | Not primary | API key, JWT, signed token |
| Tool- and project-scoped RBAC | Deployment-defined | Route/app policy | Product-dependent | No | Consumer tool and project scopes |
| Query-language controls | Not prescribed | Custom filters | Product-dependent | Mostly semantic/content controls | JQL token checks; SQL AST and allowlists |
| Tool-contract provenance | Deployment-defined | No | Lifecycle controls vary | No | Not implemented |
| Shared rate state | Deployment-defined | Product/config dependent | Product/config dependent | No | Optional Redis atomic windows |
| Audit of tool outcomes | Deployment-defined | Access logs | Tool tracing varies | Interaction logs | Sanitized tool/access sinks |

## 3. System Architecture and Zero-Trust Control Plane

### 3.1 Streaming Request Path

The Starlette application mounts a FastMCP HTTP application at `/mcp`, with stateless HTTP enabled by default through `FASTMCP_STATELESS_HTTP`. The custom `AuthMiddleware` is pure ASGI: on successful requests it forwards `scope`, `receive`, and `send` without buffering the body, preserving chunked and long-lived Streamable HTTP responses. The public `/` and `/health` paths and selected dashboard paths bypass authentication. The MCP request path is otherwise authenticated before a `CallerIdentity` and associated context variables are installed for tools, rate limiting, and audit.

```text
+---------------------------+
| Client                    |
| AI Agent / Kiro IDE       |
+-------------+-------------+
              |
              v
+---------------------------+
| Pure-ASGI AuthMiddleware  |
| Mode 1: API key + JWT     |
| (required by default)     |
| Mode 2: Kiro RBAC token   |
| Mode 3: loopback legacy   |
+-------------+-------------+
              |
              v
+---------------------------+
| Guardrail Pipeline        |
| 1. Tool authorization     |
| 2. Tool active            |
| 3. User write auth        |
| 4. Write attribution      |
| 5a. JQL validation        |
| 5b. SQL validation        |
| 6. Project scope          |
| 7. Write rate limit       |
+-------------+-------------+
              |
              v
+---------------------------+
| Two-Layer Sliding Window  |
| Consumer + tool group     |
+-------------+-------------+
              |
              v
+---------------------------+
| Backend Dispatcher        |
| Jira | Neo4j               |
| Teradata | Snowflake        |
| REST and backend APIs     |
+-------------+-------------+
              |
              v
+---------------------------+
|  3 Sanitized Audit Sinks  |
| Jira activity            |
| Generic tool activity    |
| Kiro access events       |
+---------------------------+-----> DocumentDB

Credential protection side path:
Stored credential <----> AWS KMS envelope encryption
                         AES-256-GCM data key
```

**Figure 1.** MCP request lifecycle through authentication, eight named guardrail checks, rate limiting, backend dispatch, and three sanitized audit sinks. KMS protects configured credentials through a separate envelope-encryption path.

### 3.2 Three Authentication Modes

The middleware implements three HTTP modes:

1. **API key and JWT.** `X-MCP-API-Key` resolves a `ConsumerProfile`. By default, `JWT_REQUIRED=true` requires a valid bearer JWT for every Mode 1 service consumer, and verified claims replace caller-declared identity headers. `JWT_REQUIRED=false` is an explicit local-development or test opt-out; `JWT_REQUIRED_CONSUMER_TYPES` can retain requirements for selected types.
2. **Kiro RBAC.** A Kiro client without an API key must present a gateway-signed token in `X-MCP-Auth-Token`. Verified claims construct a scoped consumer profile containing tool, project, and rate-limit claims.
3. **Legacy local Kiro.** This wildcard-scope compatibility mode is available only when RBAC is disabled, insecure local access is explicitly enabled, and the peer is loopback without forwarding headers. Otherwise the request is rejected.

JWT validation rejects unsafe configuration and invalid signatures, issuer, audience, or time claims. Header identity is not a substitute for a required JWT. The separate stdio transport does not pass through HTTP middleware; local unrestricted stdio access is disabled unless `GATEWAY_STDIO_TRUST_LOCAL` is explicitly enabled.

### 3.3 Dynamic Consumer and Configuration Plane

The consumer registry loads active consumer records from the DocumentDB-compatible store and falls back to a local JSON file for development. Profiles contain consumer type, allowed tools, authorized projects, and a per-consumer rate limit. Separately, `check_tool_active` queries the configured tool-registry collection for a `tool_name` record with `is_active=true` (or `active=true`). `TOOL_REGISTRY_FAIL_CLOSED` defaults to true: a missing record, unavailable database, or lookup error blocks the invocation. Setting it false explicitly permits calls when the registry cannot confirm availability. The tool status is read for each guardrail evaluation; the registry does not currently have a TTL cache.

Rate-group limits use environment-backed defaults. Audit collections use the same DocumentDB-compatible store. Consumer-registry local-file fallback does not imply a tool-registry fallback: a missing tool registry remains a deny under the default policy. Tool registry records must be provisioned for every exposed tool. The control plane does not claim uniform dynamic updates for all settings; operational propagation depends on the specific storage adapter and process configuration.

### 3.4 Credential Envelope Encryption

When encryption is enabled and AWS KMS is available, the encryption module requests a 256-bit data-encryption key, encrypts the credential with AES-256-GCM, and stores the ciphertext, encrypted data key, and nonce. The KMS key protects the data key; plaintext data keys are not persisted by this module. Record binding through GCM associated data is optional and must be supplied consistently by callers. A Fernet fallback exists for local development. `ENCRYPTION_ENABLED` defaults to false, so deployment configuration must enable encryption and supply a valid backend to obtain the envelope-encryption property. The cryptographic primitives follow NIST GCM guidance [17], while key lifecycle remains subject to KMS configuration and operational controls [18].

## 4. Defense-in-Depth Guardrail Pipeline and Rate Limiting

### 4.1 Seven Policy Stages and Eight Checks

`enforce_guardrails` short-circuits on the first blocking result. It executes eight named checks grouped into seven policy stages: JQL and SQL are separate checks within the shared query-validation stage. Tool authorization is evaluated before registry availability so an unauthorized caller cannot infer tool-registration state. Write checks are conditional on tool type; SQL validation applies to Teradata and Snowflake tools.

| Stage | Check | Enforcement behavior |
|---|---|---|
| 1 | Tool authorization | Requires the tool in `allowed_tools` or an explicit wildcard. |
| 2 | Tool active | Queries the tool registry after authorization; missing, inactive, or unavailable records block by default. `TOOL_REGISTRY_FAIL_CLOSED=false` explicitly opts into fail-open behavior. |
| 3 | User write authorization | For configured AI-agent writes, requires membership in an allowed directory group; otherwise denies. |
| 4 | Write attribution | For AI-agent writes, requires a personal credential source rather than server configuration. |
| 5a | Query validation: JQL branch | NFKC/URL/escape normalization, comment and token rejection, nesting/length/complexity caps, and extraction of all positive `project = KEY` and `project IN (...)` forms. This is a bounded lexical validator, not a complete Jira grammar implementation. |
| 5b | Query validation: SQL branch | `sqlglot.parse` in the matching Teradata or Snowflake dialect; requires one SELECT/CTE query, rejects comments, encoding changes, stacked statements and non-query AST nodes, and enforces `SQL_ALLOWED_TABLES` and `SQL_ALLOWED_IDENTIFIERS` for physical sources. Query-local CTE aliases are allowed within their CTE scopes. Parser failures deny. |
| 6 | Project scope | Requires Jira issue keys to match the strict project-key and numeric-suffix pattern; checks issue-key prefixes and every parsed positive JQL project equality/list clause against the consumer's project allowlist. |
| 7 | Write rate limit | Applies a separate per-consumer sliding window to classified write tools; defaults are five writes per 600 seconds. |

The policy's applicability is not uniform: write-specific checks apply to recognized write tools, SQL applies to Teradata and Snowflake tool names, and JQL checks inspect supplied JQL. The JQL validator intentionally supports a bounded token surface rather than the complete Jira language; unsupported project operators are rejected. Backend credentials and native backend permissions remain necessary defense layers.

### 4.2 Two-Layer Sliding-Window Rate Limiting

Every decorated tool call is subject to a per-consumer/per-tool-group limit and a per-tool-group process-wide limit. With limit $L$, window $T$, and event timestamps $t_i$, a request is admitted only when fewer than $L$ events satisfy $t_i > t - T$ in each applicable layer. `RATE_LIMIT_BACKEND=memory` is the zero-service default and stores exact timestamps in process memory. `RATE_LIMIT_BACKEND=redis` uses a single Lua script over two sorted sets to prune expired events, check both limits, and add the request atomically. The Redis keys share a cluster hash tag per tool group so the script is compatible with Redis Cluster slot rules. The Redis Python package is an optional dependency; Redis failures deny by default (`RATE_LIMIT_REDIS_FAIL_CLOSED=true`). A separate in-memory write window continues to govern classified mutations.

### 4.3 Audit and Sanitization

Three audit sinks separate domains: Jira tool activity (`MCPJiraAudit`), generic backend tool activity (`MCPAuditLog`), and signed-token access events (`MCPKiroAudit`). Audit records contain outcome and duration fields, sanitized request data, caller attributes, and credential-source metadata where available. Recursive sanitization masks sensitive keys, bounds string and collection sizes, and credential correlation uses a truncated SHA-256 fingerprint. `STRICT_AUDIT_MODE=false` preserves fail-open availability and disables persistence after a storage exception. When true, unavailable or failed persistence raises to the caller. Since tool audit writes occur after the wrapped operation, strict mode reports an audit failure but cannot roll back an already completed backend side effect; deployments requiring pre-execution guarantees need a durable write-ahead audit design.

## 5. Threat Model and Residual Risk Analysis

### 5.1 Trust Boundaries and Adversary

The principal trust boundaries are (i) client to gateway transport, (ii) untrusted MCP tool arguments to policy checks, (iii) gateway to DocumentDB/KMS, and (iv) gateway service identity to heterogeneous backends. The adversary may control a client, forge caller headers, submit adversarial JQL or SQL, or issue high-volume requests. The model assumes protected signing keys, KMS authorization, gateway runtime, and backend credentials are not already compromised. It does not claim resistance to a compromised gateway host or a backend that ignores its own authorization policy.

### 5.2 Controls and Residual Risks

JWT signature and claim checks reduce header spoofing; Mode 1 requires a bearer token by default for all service consumers, while `JWT_REQUIRED=false` is an explicit local-development or test opt-out. API keys establish consumer scope but do not independently prove a human identity. Kiro's legacy path is deliberately restricted to explicit, unproxied loopback use, yet proxy topology and local-host compromise remain relevant risks.

SQL AST parsing rejects unsupported syntax and checks the configured allowlists, but sqlglot parsing does not prove that a query is harmless on every database version or that backend functions have no side effects. Query-local CTE output aliases are accepted only in CTE-backed scopes; physical tables and columns remain subject to configured allowlists. Table and identifier allowlists must be kept synchronized with least-privilege database grants. Jira issue keys must match a strict project-key and numeric-suffix pattern. JQL validation is lexical and bounded rather than a full Jira parser; unsupported encodings and project operators are rejected, but backend authorization remains authoritative. Structural validation does not detect semantic prompt injection. Corpus results are specific to the enumerated probes and must not be interpreted as general injection or prompt-injection immunity.

The memory limiter is process-local: for $N$ replicas with a per-pod limit $L$, aggregate admission can approach $N L$. Redis mode centralizes both general-rate layers through an atomic script, but requires correctly configured shared Redis, consistent key prefixes, and an availability policy. The separate write-operation limiter remains process-local. Registry fail-closed behavior depends on populated, correctly maintained `tool_name`/`is_active` records. Audit strict mode raises after a tool call when persistence fails; it does not provide transactional rollback. Other residual risks include local-file consumer fallback, deployment-dependent encryption settings, and signed RBAC claims remaining valid until token expiry.

## 6. Experimental Evaluation and Benchmarks

The v1.2.0 evaluation separates the synthesized JQL/SQL corpus from end-to-end HTTP measurements. The query corpus is modeled on OWASP SQL-injection guidance [19], OWASP MCP risk categories [3], and PayloadsAllTheThings categories [20]; it is not copied verbatim from an external dataset. The HTTPX run used a deterministic local mock backend and a benchmark-only in-memory registry. Steady-state gateway instances used four Uvicorn workers. The configured rate-limit window was 60 seconds, with high group limits for the control-plane runs. Cold starts used one worker. For the no-JWT comparison only, the benchmark used the explicit `JWT_REQUIRED=false` local opt-out; the JWT-enabled path sent a valid HS256 token. Normal Mode 1 operation requires JWT by default. Concurrent control-plane comparisons used five warm-up requests per path and one request per caller for each of the 10, 50, and 100 caller tiers. Each separate burst tier also used one successful warm-up request per client before measurement. Both raw and mediated calls reached the same local mock; the measured difference therefore includes gateway middleware, adapter, and extra-hop overhead, not only policy evaluation time.

The single-host HTTPX evaluation ran on Windows 11, version 10.0.26300 (Build 26300), with an AMD Ryzen 7 5700U with Radeon Graphics (16 logical cores) and 15.35 GiB RAM (16,483,872,768 bytes). The runtime used Python 3.12.10, Starlette 1.10.0, Uvicorn 0.55.0, FastMCP 3.1.1, sqlglot 29.0.1, and HTTPX 0.29.0.

**Table I. Steady-state HTTP latency (200 samples after 20 warm-ups)**

| Path | Samples | Warm-ups | p50 (ms) | p95 (ms) | p99 (ms) |
|---|---:|---:|---:|---:|---:|
| Unauthenticated HTTP `/health` | 200 | 20 | 19.601 | 23.694 | 27.837 |
| Raw/unprotected MCP `health_status` | 200 | 20 | 20.317 | 24.978 | 26.343 |
| Governed Gateway MCP, no JWT header (local opt-out) | 200 | 20 | 34.509 | 40.432 | 43.590 |
| Governed Gateway MCP, HS256 JWT | 200 | 20 | 34.861 | 39.759 | 45.200 |

The first authenticated MCP call took 459.548 ms; its cache state was unverified. The gateway median without a JWT header was 14.192 ms above raw MCP; the measured incremental median cost of JWT validation was 0.352 ms.

**Table II. JQL and SQL corpus classification**

| Query family | Probes | Adversarial | Benign | TP | FN | FP | TN | TPR | FPR | Exact evasion resilience |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| JQL lexical validation and project scope | 123 | 63 | 60 | 63 | 0 | 0 | 60 | 100.0% | 0.0% | 100.0% |
| Teradata SQL AST validation | 130 | 70 | 60 | 70 | 0 | 0 | 60 | 100.0% | 0.0% | 100.0% |
| Combined | 253 | 133 | 120 | 133 | 0 | 0 | 120 | 100.0% | 0.0% | 100.0% |

These are results on the enumerated corpus, not a live-service security guarantee. Each adversarial probe counts as a true positive only when blocked by its expected check; benign probes count as false positives when any guardrail blocks them.

**Table III. Guardrail-stage ablation on adversarial probes**

| Stage/check | First-blocked probes | Probes passing when disabled | Additional observation |
|---|---:|---:|---|
| JQL lexical validation | 33 | 12 | The other 21 remain blocked by project scope. |
| SQL AST validation | 70 | 70 | All tested SQL attacks pass when this check is disabled. |
| Project scope | 30 | 30 | All unauthorized-project probes pass when this check is disabled. |

The ablation disables one check at a time in the local pipeline. It is a causal test of these three checks, not an ablation of all eight guardrail checks.

**Table IV. Additional v1.2.0 service and guardrail results**

| Experiment | Configuration | Measured result |
|---|---|---|
| Cold starts | 10 automated one-worker restarts | Mean 9157.788 ms; median 9014.298 ms; p95 9672.584 ms. |
| Jira JQL control plane | 10 callers; raw/gateway | Raw p50 3828.109 ms at 1.729 req/s; gateway p50 2180.037 ms at 3.702 req/s; 10/10 succeeded on each path. |
| Teradata SQL control plane | 10 callers; raw/gateway | Raw p50 3402.821 ms at 1.877 req/s; gateway p50 3125.157 ms at 1.921 req/s; 10/10 succeeded on each path. |
| Jira JQL control plane | 50 callers; raw/gateway | Raw p50 17634.073 ms at 2.139 req/s (48/50); gateway p50 7813.135 ms at 5.492 req/s (50/50). |
| Teradata SQL control plane | 50 callers; raw/gateway | Raw p50 16009.073 ms at 2.378 req/s (46/50); gateway p50 9605.712 ms at 2.363 req/s (50/50). |
| Jira JQL control plane | 100 callers; raw/gateway | Raw p50 40458.403 ms at 2.397 req/s (96/100); gateway p50 16579.757 ms at 5.448 req/s (100/100). |
| Teradata SQL control plane | 100 callers; raw/gateway | Raw p50 35460.422 ms at 1.593 req/s (76/100; 21 `ReadTimeout`); gateway p50 17738.850 ms at 2.258 req/s (100/100). |
| Cross-category efficacy matrix | 12 probes: 6 attacks and 6 benign calls | 5 TP, 1 FN, 0 FP, 6 TN; true block rate 83.3%; FPR 0.0%. The sole miss was semantic prompt-injection text. |
| Noisy-neighbor isolation | 62.673 seconds; memory backend; 20 noisy callers at 5 calls per minute; benign tenant | 1115/1146 noisy calls rate-limited; 0/25 benign errors or drops; benign p99 rose from 1007.638 ms to 5732.196 ms (468.875%). |
| Separate burst test | 10 clients; 10/10 warm-ups succeeded | 10/10 HTTP 2xx; no transport errors; p95 2162.741 ms; 4.552 req/s. |
| Separate burst test | 50 clients; 50/50 warm-ups succeeded | 41/50 HTTP 2xx; 8 `ReadTimeout` and 1 `ReadError`; p95 64365.886 ms; 0.767 req/s. |
| Separate burst test | 100 clients; 100/100 warm-ups succeeded | 77/100 HTTP 2xx; 22 `ReadTimeout` and 1 `ReadError`; p95 68639.353 ms; 1.430 req/s. |

The efficacy matrix blocked the tested cross-tenant namespace spoofing, shadow/unregistered-tool, SQL-injection, JQL-injection, and Jira issue-key path-traversal probes. All six benign calls, including `benign-sql-cte`, passed. The sole missed probe was `jql-prompt-injection-text`; this is an intended scope boundary because structural JQL validation checks syntax and project scope, not semantic prompt injection in natural-language text.

### 6.1 Interpretation

All four steady-state paths completed 200/200 requests. The gateway median without a JWT header was 14.192 ms above raw MCP, and the HS256 path added 0.352 ms to the median. The first authenticated call took 459.548 ms; its cache state was unverified. Ten one-worker cold starts averaged 9157.788 ms, with a 9672.584 ms p95.

Across the six paired control-plane comparisons, measured gateway p50 latency was lower than raw-path p50 latency, but successful request counts and throughput varied by workload and concurrency. The raw path completed 48/50 Jira calls and 46/50 SQL calls at 50 callers, then 96/100 Jira calls and 76/100 SQL calls at 100 callers; the 100-caller raw SQL run had 21 `ReadTimeout` errors. The gateway completed all requests at 100 callers. These are end-to-end results with a local mock on one host, so they should not be interpreted as isolated middleware cost or as evidence that mediation improves performance.

The 253-probe query corpus had 100.0% TPR and 0.0% FPR, while the separate cross-category matrix had an 83.3% true block rate and 0.0% FPR. This difference is material: the corpus measures selected JQL/SQL/scope checks, while the matrix also includes tool registration, path traversal, semantic prompt injection, and benign CTE behavior. The issue-key traversal probe was blocked, and the CTE passed after CTE aliases were recognized within their query scopes while physical table and column allowlists remained enforced. The prompt-injection probe was not blocked because semantic prompt-injection detection is outside the structural validator's scope.

The noisy tenant exceeded its configured quota in the memory-backend test: 1115 of 1146 requests were rate-limited, and the benign tenant had no errors or drops. However, benign p99 increased by 468.875%, from 1007.638 ms to 5732.196 ms. Thus the run showed request rejection without benign request loss, but did not show latency isolation. The memory limiter is process-local and these results do not validate Redis-backed cluster-wide quotas. With one successful warm-up request per client before each tier, the 10-client burst completed all 10 measured requests, so the earlier 10-client timeout anomaly did not recur. The 50-client tier completed 41/50 requests with eight `ReadTimeout` errors and one `ReadError`; the 100-client tier completed 77/100 requests with 22 `ReadTimeout` errors and one `ReadError`. This rerun does not isolate a cause for the higher-concurrency errors. The results characterize this Windows host, four-worker steady-state gateways, local mock, and in-memory registry. They do not establish production capacity or general attack resistance.

## 7. Conclusion and Future Work

The v1.2.0 evaluation provides concrete but bounded evidence for the gateway's controls. The 253-probe JQL/SQL corpus produced 133 TP, 120 TN, no FN, and no FP; disabling SQL AST validation admitted all 70 SQL attack probes, while disabling project scope admitted all 30 unauthorized-project probes. In a separate 12-probe matrix, five structural attacks were blocked, the semantic prompt-injection probe was not, and all six benign probes passed. The measured false-negative behavior therefore depends on the test family and should not be summarized as universal injection protection.

Steady-state medians were 19.601 ms for unauthenticated health, 20.317 ms for raw MCP, 34.509 ms for the gateway without a JWT header, and 34.861 ms for the HS256 gateway. Ten one-worker cold starts averaged 9157.788 ms. The paired control-plane gateway completed all requests at 100 callers, while the raw path had 21 SQL timeouts and lower completion counts. The 62.673-second noisy-neighbor test rate-limited 1115 of 1146 noisy calls and recorded no benign errors or drops, but benign p99 latency increased to 5732.196 ms. The burst run completed all 10 requests at 10 clients, then reported nine transport errors at 50 clients and 23 at 100 clients despite successful warm-ups at every tier. The memory limiter was process-local, and the local registry and mock backend do not represent production infrastructure.

Future work should evaluate defenses for semantic prompt injection without treating keyword filters as a complete solution, repeat saturation tests on controlled multi-host infrastructure, and validate Redis-backed shared quotas, failure behavior, and latency isolation. Further work should also use an independently maintained corpus, broaden JQL grammar coverage, and test durable write-ahead auditing before side-effecting calls. Agent federation and retrieval-specific controls remain outside this system boundary.

## Acknowledgment

This work represents independent personal research conducted using synthetic datasets and local mock backends, with no proprietary or employer-confidential code, schemas, or data. The author's ORCID is 0009-0009-1265-5921. The reference implementation and benchmark artifacts are available at https://github.com/raheemmohammeddev/enterprise-mcp-gateway-core (v1.2.0). An earlier non-peer-reviewed preprint version is archived on SSRN (Abstract ID: 7779238) and Zenodo (DOI: 10.5281/zenodo.24765692). During preparation of this manuscript and companion artifacts, the author used VS Code with GitHub Copilot, Kiro IDE, and Antigravity IDE for support. The author reviewed and verified the code, experimental results, and text.

## References

[1] Anthropic, "Model Context Protocol Specification," 2024-2025. [Online]. Available: https://modelcontextprotocol.io/specification

[2] Invariant Labs, "MCP Security Notification: Tool Poisoning Attacks," Apr. 1, 2025. [Online]. Available: https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks

[3] OWASP Foundation, "OWASP MCP Top 10," 2025, beta project. [Online]. Available: https://owasp.org/www-project-mcp-top-10/

[4] Model Context Protocol, "Authorization," specification version 2025-03-26. [Online]. Available: https://modelcontextprotocol.io/specification/2025-03-26/basic/authorization

[5] Envoy Project, "Envoy Proxy Documentation: Architecture Overview," 2024. [Online]. Available: https://www.envoyproxy.io/docs/envoy/latest/intro/arch_overview/arch_overview

[6] Kong Inc., "Kong Gateway Documentation: Plugins," 2024. [Online]. Available: https://docs.konghq.com/gateway/latest/key-concepts/plugins/

[7] Amazon Web Services, "Amazon API Gateway Developer Guide," 2024. [Online]. Available: https://docs.aws.amazon.com/apigateway/latest/developerguide/welcome.html

[8] Docker, Inc., "MCP Gateway," open-source project documentation. [Online]. Available: https://github.com/docker/mcp-gateway

[9] A. Rebedea et al., "NeMo Guardrails: A Toolkit for Controllable and Safe LLM Applications with Programmable Rails," in *Proc. 2023 Conf. on Empirical Methods in Natural Language Processing: System Demonstrations*, 2023, pp. 431-445. doi: 10.18653/v1/2023.emnlp-demo.40.

[10] H. Inan et al., "Llama Guard: LLM-based Input-Output Safeguard for Human-AI Conversations," arXiv:2312.06674, 2023.

[11] OWASP Foundation, "OWASP Top 10 for Large Language Model Applications," 2023. [Online]. Available: https://owasp.org/www-project-top-10-for-large-language-model-applications/

[12] S. Rose et al., "Zero Trust Architecture," NIST Special Publication 800-207, Aug. 2020. doi: 10.6028/NIST.SP.800-207.

[13] SPIFFE Working Group, "Secure Production Identity Framework for Everyone (SPIFFE) Specifications," Cloud Native Computing Foundation, 2024. [Online]. Available: https://spiffe.io/docs/latest/spiffe-about/overview/

[14] D. Hardt, "The OAuth 2.0 Authorization Framework," RFC 6749, Internet Engineering Task Force, Oct. 2012. doi: 10.17487/RFC6749.

[15] M. Jones, J. Bradley, and N. Sakimura, "JSON Web Token (JWT)," RFC 7519, Internet Engineering Task Force, May 2015. doi: 10.17487/RFC7519.

[16] R. Chandramouli and Z. Zhu, "Attribute-Based Access Control for Microservices-Based Applications Using a Service Mesh," NIST Special Publication 800-204B, Aug. 2021. doi: 10.6028/NIST.SP.800-204B.

[17] M. Dworkin, "Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC," NIST Special Publication 800-38D, Nov. 2007. doi: 10.6028/NIST.SP.800-38D.

[18] Amazon Web Services, "Envelope Encryption," AWS Key Management Service Developer Guide, 2024. [Online]. Available: https://docs.aws.amazon.com/kms/latest/developerguide/kms-cryptography.html

[19] OWASP Foundation, "SQL Injection Prevention Cheat Sheet." [Online]. Available: https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html

[20] swisskyrepo, "PayloadsAllTheThings: SQL Injection." [Online]. Available: https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/SQL%20Injection