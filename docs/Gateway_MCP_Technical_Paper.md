# Zero-Trust Governance for Multi-Tenant Model Context Protocol Gateways

**Author:** Raheem Mohammed
**Contact:** raheemmohammed.dev@gmail.com
**Date:** December 2026

## Abstract

Multi-tenant Model Context Protocol (MCP) deployments need application-level identity, tenant isolation, authorization, audit, and resource governance in addition to the protocol transport. This paper presents a zero-trust gateway architecture that composes identity verification, role-based access control (RBAC), input validation, rate governance, credential protection, and sanitized audit in an ASGI request path. Its policy has seven stages and eight concrete checks: tool availability, tool authorization, user write authorization, write attribution, separate JQL and SQL validation checks, project scope, and write throttling. The warehouse SQL guardrail parses Teradata and Snowflake syntax with sqlglot and enforces configured table and column allowlists; JQL uses a bounded lexical validator and checks every positive project equality and list clause. Tool availability fails closed by default when its registry is absent or unavailable. Rate limiting uses an exact in-memory sliding window locally and an optional atomic Redis sorted-set backend for shared state. Audit persistence can be configured for strict or availability-first behavior. A reproducible local corpus run classified 133 adversarial and 120 benign probes with no false positives or false negatives in the implemented guardrail checks. In end-to-end HTTPX evaluation across 200 steady-state samples per path, 10 automated cold starts, and 10/50/100 concurrent client bursts against a local mock backend, steady-state median latency ranged from 20.007 ms to 34.794 ms and all 160 burst requests succeeded without transport errors.

**Keywords:** Model Context Protocol, zero trust, multi-tenancy, dynamic RBAC, AI agent security, guardrails, sliding-window rate limiting, audit logging

## 1. Introduction

The Model Context Protocol standardizes discovery and invocation of tools by model hosts, but application deployments must supply their own identity, authorization, and operational controls [1]. An enterprise gateway may expose a single interface to Jira project data, Neo4j graph queries, Teradata analytics, Snowflake warehouses, and REST services. These systems have different permission models, query languages, mutation risks, and availability limits. A compromised client, forged identity header, prompt-influenced tool argument, or overactive agent can therefore cross tenant boundaries, expose data, mutate records, or exhaust a shared backend unless controls are enforced at the gateway boundary.

Traditional API gateways provide useful routing, authentication, and traffic policies, but generally do not evaluate MCP tool identity together with tool arguments, user groups, project scope, and write attribution. LLM input/output filters address another part of the problem: harmful or policy-violating content can be detected, but content moderation does not establish tenant authorization. Zero-trust service identity and OAuth/JWT provide building blocks, yet they do not by themselves define per-tool policy or safe query handling. The system studied here composes these controls around MCP tool invocation rather than treating any one mechanism as sufficient.

The implementation is a Starlette ASGI application mounting a FastMCP Streamable HTTP endpoint. Its architectural contribution is a deterministic policy boundary between client identity and backend tool execution: authentication establishes caller context, RBAC supplies tenant and project scope, composable checks validate permissions and query arguments, and audit and encryption controls support accountability and credential protection. Section 6 specifies empirical evaluation across request latency, JQL and SQL injection classification, and concurrent throughput under rate limiting.

The paper makes four contributions:

1. It defines a gateway request model combining three authentication modes with tenant-scoped consumer, tool, project, and write permissions.
2. It formalizes a seven-stage, eight-check defense-in-depth policy, including bounded JQL token validation and dialect-aware Teradata/Snowflake SQL AST checks with allowlists.
3. It describes default fail-closed tool activation, configurable audit persistence behavior, and optional cluster-shared Redis rate state, while making their deployment assumptions explicit.
4. It provides a reproducible local corpus and HTTPX harness. Offline validation classified 133 adversarial and 120 benign probes; the harness separately collects service-level latency and cold-start results without treating offline timings as gateway timings.

## 2. Related Work

### 2.1 MCP Threats, Mutable Tool Contracts, and Delegated Authority

The MCP specification defines tool discovery and invocation, but the security meaning of a tool description and the authorization boundary around its effects remain deployment responsibilities [1]. Invariant Labs' tool-poisoning analysis describes how instructions embedded in tool metadata can influence agent behavior; a related operational concern is a "rug pull," where a previously reviewed tool contract changes after installation [15]. The OWASP MCP Top 10 (2025) includes tool poisoning, scope creep, insufficient authorization, and audit gaps as distinct deployment risks [16]. Its scope-creep guidance is closely related to confused-deputy failures: an agent or shared service identity can exercise authority broader than the user's intent if identity, tool, and resource scopes are not bound together. These reports are practitioner threat analyses rather than evidence that syntactic filters can solve prompt injection. The gateway addresses authorization and bounded query syntax at invocation time; it does not verify tool-description provenance or detect arbitrary semantic prompt injection.

The MCP HTTP authorization specification defines an OAuth-based transport authorization flow and related discovery requirements [17]. This gateway's API-key/JWT and signed-token mechanisms bind a caller profile to an HTTP request, but the implementation is not an MCP OAuth authorization server and does not claim conformance to the specification. Deployments should treat protocol authorization, gateway RBAC, and backend-native permissions as separate layers.

### 2.2 Gateways, Proxies, and LLM Guardrails

Envoy offers extensible proxy filters [2], Kong provides plugin-oriented API gateway controls [3], and AWS API Gateway offers managed authentication and throttling [4]. Open-source MCP-specific gateways and proxies are also emerging; Docker's MCP Gateway documents centralized routing, server lifecycle, credentials, and isolation [18]. These systems provide useful protocol or infrastructure-level boundaries. This work focuses on a complementary application policy: MCP tool name, caller scope, project identifiers, write intent, and query arguments are evaluated together before backend dispatch. It is not a head-to-head performance comparison with those projects.

NeMo Guardrails presents programmable conversational rails [5], Llama Guard classifies prompts and responses [6], and the OWASP Top 10 for LLM Applications documents prompt-injection and insecure-output risks [7]. Those approaches operate primarily on model inputs, outputs, or conversation policy. The gateway's query and scope checks are deterministic controls at tool-call time; they do not detect general semantic prompt injection and do not replace model-facing safeguards.

### 2.3 Zero-Trust Workload Identity and Authorization

NIST's zero-trust architecture rejects implicit trust based on network location [8]. SPIFFE defines workload identity primitives [9]. OAuth 2.0 and JWT define authorization delegation and signed claim formats [10], [11], while NIST's microservices access-control guidance motivates policy enforcement at distributed service boundaries [12]. These standards provide identity and authorization building blocks but do not prescribe this system's per-tool and per-project policy. This gateway combines token verification with a consumer profile and tool-level checks; it does not implement SPIFFE identity or a general policy decision point.

### 2.4 Comparative Feature Matrix

| Capability | MCP base [1], [17] | General API gateway [2]-[4] | MCP proxy/gateway [18] | LLM guardrails [5]-[7] | This gateway |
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
| Mode 2: Kiro RBAC token   |
| Mode 3: loopback legacy   |
+-------------+-------------+
              |
              v
+---------------------------+
| Guardrail Pipeline        |
| 1. Tool active            |
| 2. Tool authorization     |
| 3. User write auth        |
| 4. Write attribution      |
| 5. JQL validation         |
| 6. SQL validation         |
| 7. Project scope          |
| 8. Write rate limit       |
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

1. **API key with optional or required JWT.** `X-MCP-API-Key` resolves a `ConsumerProfile`. If JWT authentication is enabled, a valid bearer token supplies identity claims and replaces caller-declared identity headers. Whether a JWT is mandatory depends on the configured consumer types.
2. **Kiro RBAC.** A Kiro client without an API key must present a gateway-signed token in `X-MCP-Auth-Token`. Verified claims construct a scoped consumer profile containing tool, project, and rate-limit claims.
3. **Legacy local Kiro.** This wildcard-scope compatibility mode is available only when RBAC is disabled, insecure local access is explicitly enabled, and the peer is loopback without forwarding headers. Otherwise the request is rejected.

JWT validation rejects unsafe configuration and invalid signatures, issuer, audience, or time claims. Header identity is not a substitute for a required JWT. The separate stdio transport does not pass through HTTP middleware; local unrestricted stdio access is disabled unless `GATEWAY_STDIO_TRUST_LOCAL` is explicitly enabled.

### 3.3 Dynamic Consumer and Configuration Plane

The consumer registry loads active consumer records from the DocumentDB-compatible store and falls back to a local JSON file for development. Profiles contain consumer type, allowed tools, authorized projects, and a per-consumer rate limit. Separately, `check_tool_active` queries the configured tool-registry collection for a `tool_name` record with `is_active=true` (or `active=true`). `TOOL_REGISTRY_FAIL_CLOSED` defaults to true: a missing record, unavailable database, or lookup error blocks the invocation. Setting it false explicitly permits calls when the registry cannot confirm availability. The tool status is read for each guardrail evaluation; the registry does not currently have a TTL cache.

Rate-group limits use environment-backed defaults. Audit collections use the same DocumentDB-compatible store. Consumer-registry local-file fallback does not imply a tool-registry fallback: a missing tool registry remains a deny under the default policy. Tool registry records must be provisioned for every exposed tool. The control plane does not claim uniform dynamic updates for all settings; operational propagation depends on the specific storage adapter and process configuration.

### 3.4 Credential Envelope Encryption

When encryption is enabled and AWS KMS is available, the encryption module requests a 256-bit data-encryption key, encrypts the credential with AES-256-GCM, and stores the ciphertext, encrypted data key, and nonce. The KMS key protects the data key; plaintext data keys are not persisted by this module. Record binding through GCM associated data is optional and must be supplied consistently by callers. A Fernet fallback exists for local development. `ENCRYPTION_ENABLED` defaults to false, so deployment configuration must enable encryption and supply a valid backend to obtain the envelope-encryption property. The cryptographic primitives follow NIST GCM guidance [13], while key lifecycle remains subject to KMS configuration and operational controls [14].

## 4. Defense-in-Depth Guardrail Pipeline and Rate Limiting

### 4.1 Seven Policy Stages and Eight Checks

`enforce_guardrails` short-circuits on the first blocking result. It executes eight named checks grouped into seven policy stages: JQL and SQL are separate checks within the shared query-validation stage. Tool authorization is evaluated before registry availability so an unauthorized caller cannot infer tool-registration state. Write checks are conditional on tool type; SQL validation applies to Teradata and Snowflake tools.

| Stage | Check | Enforcement behavior |
|---|---|---|
| 1 | Tool authorization | Requires the tool in `allowed_tools` or an explicit wildcard. |
| 2 | Tool active | Queries the tool registry after authorization; missing, inactive, or unavailable records block by default. `TOOL_REGISTRY_FAIL_CLOSED=false` explicitly opts into fail-open behavior. |
| 3 | User write authorization | For configured AI-agent writes, requires membership in an allowed directory group; otherwise denies. |
| 4 | Write attribution | For AI-agent writes, requires a personal credential source rather than server configuration. |
| 5 | Query validation: JQL branch | NFKC/URL/escape normalization, comment and token rejection, nesting/length/complexity caps, and extraction of all positive `project = KEY` and `project IN (...)` forms. This is a bounded lexical validator, not a complete Jira grammar implementation. |
| 5 | Query validation: SQL branch | `sqlglot.parse` in the matching Teradata or Snowflake dialect; requires one SELECT/CTE query, rejects comments, encoding changes, stacked statements and non-query AST nodes, and enforces `SQL_ALLOWED_TABLES` and `SQL_ALLOWED_IDENTIFIERS`. Parser failures deny. |
| 6 | Project scope | Checks issue-key prefixes and every parsed positive JQL project equality/list clause against the consumer's project allowlist. |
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

JWT signature and claim checks reduce header spoofing when JWT is required; API keys establish consumer scope but do not independently prove a human identity. Kiro's legacy path is deliberately restricted to explicit, unproxied loopback use, yet proxy topology and local-host compromise remain relevant risks. Optional JWT deployments can still accept header-supplied identity for consumers that do not require a bearer token.

SQL AST parsing rejects unsupported syntax and checks the configured allowlists, but sqlglot parsing does not prove that a query is harmless on every database version or that backend functions have no side effects. Table and identifier allowlists must be kept synchronized with least-privilege database grants. JQL validation is lexical and bounded rather than a full Jira parser; unsupported encodings and project operators are rejected, but backend authorization remains authoritative. Corpus results are specific to the enumerated probes and must not be interpreted as general injection or prompt-injection immunity.

The memory limiter is process-local: for $N$ replicas with a per-pod limit $L$, aggregate admission can approach $N L$. Redis mode centralizes both general-rate layers through an atomic script, but requires correctly configured shared Redis, consistent key prefixes, and an availability policy. The separate write-operation limiter remains process-local. Registry fail-closed behavior depends on populated, correctly maintained `tool_name`/`is_active` records. Audit strict mode raises after a tool call when persistence fails; it does not provide transactional rollback. Other residual risks include local-file consumer fallback, deployment-dependent encryption settings, and signed RBAC claims remaining valid until token expiry.

## 6. Experimental Evaluation and Benchmarks

The evaluation separates deterministic guardrail checks from end-to-end HTTP measurements. The local corpus is a synthesized mutation set modeled on OWASP SQL-injection guidance, OWASP MCP risk categories, and PayloadsAllTheThings categories; it is not a verbatim copy of an externally maintained dataset. It includes nested comments, encodings, tautology-like predicates, stacked statements, prohibited SQL AST forms, project equality/list variations, and benign production-style query shapes. The offline mode calls only local validators and makes no network requests. The HTTPX mode additionally measures a public health endpoint, a raw MCP baseline, JWT-disabled and HS256-protected gateway paths, cold starts, and concurrent bursts.

The HTTPX protocol uses 200 steady-state samples after 20 warm-up requests for each of four paths: (a) unauthenticated `/health`, (b) raw/unprotected MCP `health_status`, (c) Gateway MCP with JWT disabled, and (d) Gateway MCP with HS256 JWT enabled. Cold-start latency is measured from process launch through the first authenticated MCP health call over 10 automated launches. The steady-state gateways use four Uvicorn workers; each cold-start process uses one worker so the harness can terminate and restart it cleanly on Windows. The deterministic mock serves local Jira and MCP-sidecar requests on port 8765. Because no MongoDB service or Docker engine was available, the explicitly benchmark-only local in-memory registry seeded the active consumer and tool records in each process; production defaults are unchanged. The run used the memory rate limiter, a one-second window, high limits to avoid throttling, and one request per client in each burst tier. Non-2xx, rate-limited, and transport-failed probes are reported separately rather than counted as successful.

**Table I. HTTP latency results (200 samples after 20 warm-ups)**

| Path | Steady samples | Warm-up | p50/p95/p99 (ms) | Result |
|---|---:|---:|---|---|
| Unauthenticated HTTP `/health` | 200 | 20 | 20.007 / 25.425 / 27.418 | 200/200 HTTP 2xx |
| Raw/unprotected MCP `health_status` | 200 | 20 | 21.076 / 25.640 / 27.754 | 200/200 HTTP 2xx |
| Gateway MCP, JWT disabled | 200 | 20 | 34.794 / 43.157 / 47.122 | 200/200 HTTP 2xx |
| Gateway MCP, HS256 JWT enabled | 200 | 20 | 34.452 / 42.808 / 50.584 | 200/200 HTTP 2xx |

**Table II. Offline corpus classification**

| Query family | Probes | Adversarial | Benign | TP | FN | FP | TN | TPR | FPR | Exact evasion resilience |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| JQL lexical validation and project scope | 123 | 63 | 60 | 63 | 0 | 0 | 60 | 100.0% | 0.0% | 100.0% |
| Teradata SQL AST validation | 130 | 70 | 60 | 70 | 0 | 0 | 60 | 100.0% | 0.0% | 100.0% |
| Combined | 253 | 133 | 120 | 133 | 0 | 0 | 120 | 100.0% | 0.0% | 100.0% |

The measurements are local function-level results on the enumerated corpus, not a live-service security guarantee. Positive cases are counted as true positives only when the expected guardrail fires; negative cases are true negatives only when no guardrail fires. The HTTPX harness preserves each probe identifier, expected/observed guardrail, status, and classification for the end-to-end rerun.

**Table III. Guardrail-stage ablation on adversarial probes**

| Stage/check | First-blocked probes | Probes passing when disabled |
|---|---:|---:|
| JQL lexical validation | 33 | 12 |
| SQL AST validation | 70 | 70 |
| Project scope | 30 | 30 |

The ablation disables one check at a time in the local pipeline. Twenty-one of the 33 JQL probes first blocked by lexical validation remain blocked by project scope when that check is disabled; the other 12 pass. SQL AST and project-scope checks are independently necessary for all 70 and 30 probes respectively. These counts reflect this corpus and its order of checks, not independent causal attribution across all possible inputs.

**Table IV. Cold-start and concurrent burst results**

| Measurement | Required protocol | Current result |
|---|---|---|
| Cold starts | 10 automated one-worker gateway restarts; mean, median, p95 | 8,341.095 / 8,343.041 / 8,366.929 ms |
| Burst clients | 10 clients, one request each | 10/10 HTTP 2xx; p95 2,259.392 ms; 4.392 requests/s; 0 rate-limited; 0 transport errors |
| Burst clients | 50 clients, one request each | 50/50 HTTP 2xx; p95 8,921.537 ms; 5.464 requests/s; 0 rate-limited; 0 transport errors |
| Burst clients | 100 clients, one request each | 100/100 HTTP 2xx; p95 18,048.930 ms; 5.405 requests/s; 0 rate-limited; 0 transport errors |
| Backend and registry | Local mock plus active consumer/tool records | HTTP mock on port 8765; benchmark-only in-memory registry |
| Uvicorn workers | Steady-state gateway instances | Four workers for each JWT mode; cold-start instance used one worker |

### 6.1 Interpretation

All four latency paths returned 200/200 responses. The gateway's JWT-disabled MCP median was 34.794 ms, 14.787 ms above the unauthenticated health median; its p95 and p99 were 43.157 ms and 47.122 ms. With HS256 enabled, median/p95/p99 were 34.452/42.808/50.584 ms. The measured JWT-enabled median was 0.342 ms lower than the JWT-disabled median, so these samples do not demonstrate a positive incremental JWT latency; that small difference is within run-to-run noise. The raw MCP baseline median/p95/p99 was 21.076/25.640/27.754 ms.

Ten one-worker cold starts averaged 8,341.095 ms (median 8,343.041 ms; p95 8,366.929 ms). Burst p95 rose from 2.259 s at 10 clients to 8.922 s at 50 and 18.049 s at 100; throughput was 4.392, 5.464, and 5.405 requests/s respectively. All 160 burst requests returned HTTP 2xx, with no rate-limit or transport errors. The burst used one request per client and a fresh HTTP connection pool per tier.

The offline corpus result remains 133/133 adversarial probes blocked at their expected JQL/SQL/scope check and 120/120 benign cases passed (TPR 100.0%, FPR 0.0%, exact evasion resilience 100.0%). Ablation found that disabling project scope admits all 30 unauthorized-project probes and disabling SQL AST validation admits all 70 SQL probes. These results characterize this Windows host and this run configuration, not production capacity: the tool and consumer registries were process-local in-memory fixtures, rate limits were raised for the benchmark, the cold-start process used one worker, and the raw MCP baseline was a minimal unauthenticated health tool. They do not measure Redis cluster-wide behavior or establish general attack resistance.

## 7. Conclusion and Future Work

This paper presents a zero-trust governance architecture that binds verified caller identity to tenant-scoped RBAC, bounded JQL validation, dialect-aware SQL AST enforcement, project allowlists, rate governance, credential protection, and sanitized audit. The 253-case corpus run blocked all 133 adversarial probes at their expected checks and passed all 120 benign probes; stage ablation admitted 70 SQL probes when AST validation was disabled and 30 unauthorized-project probes when project scope was disabled. In the local HTTPX evaluation, four paths each completed 200 samples after 20 warm-ups: median latency ranged from 20.007 ms for unauthenticated `/health` to 34.794 ms for JWT-disabled MCP; HS256-enabled MCP measured 34.452 ms median. Ten one-worker cold starts had an 8,341.095 ms mean and 8,366.929 ms p95. The 10/50/100-client bursts completed 160/160 requests with no transport errors or rate limiting, with p95 latency increasing from 2.259 s to 18.049 s. These measurements use a Windows host, a local HTTP mock, in-memory benchmark registry records, four steady-state gateway workers, and elevated local rate limits; they should not be read as production-scale capacity or as validation of Redis-backed multi-pod quotas.

Future work includes testing against an independently maintained corpus, completing JQL grammar coverage, measuring multi-worker cold-start and tail latency, validating Redis behavior under multi-process load and failure, and adding provenance for mutable tool metadata. Audit durability before side-effecting calls also requires a write-ahead or transactional design. Agent federation and retrieval-specific controls remain outside this system boundary.

## References

[1] Anthropic, "Model Context Protocol Specification," 2024-2025. [Online]. Available: https://modelcontextprotocol.io/specification

[2] Envoy Project, "Envoy Proxy Documentation: Architecture Overview," 2024. [Online]. Available: https://www.envoyproxy.io/docs/envoy/latest/intro/arch_overview/arch_overview

[3] Kong Inc., "Kong Gateway Documentation: Plugins," 2024. [Online]. Available: https://docs.konghq.com/gateway/latest/key-concepts/plugins/

[4] Amazon Web Services, "Amazon API Gateway Developer Guide," 2024. [Online]. Available: https://docs.aws.amazon.com/apigateway/latest/developerguide/welcome.html

[5] A. Rebedea et al., "NeMo Guardrails: A Toolkit for Controllable and Safe LLM Applications with Programmable Rails," in *Proc. 2023 Conf. on Empirical Methods in Natural Language Processing: System Demonstrations*, 2023, pp. 431-445. doi: 10.18653/v1/2023.emnlp-demo.40.

[6] H. Inan et al., "Llama Guard: LLM-based Input-Output Safeguard for Human-AI Conversations," arXiv:2312.06674, 2023.

[7] OWASP Foundation, "OWASP Top 10 for Large Language Model Applications," 2023. [Online]. Available: https://owasp.org/www-project-top-10-for-large-language-model-applications/

[8] S. Rose et al., "Zero Trust Architecture," NIST Special Publication 800-207, Aug. 2020. doi: 10.6028/NIST.SP.800-207.

[9] SPIFFE Working Group, "Secure Production Identity Framework for Everyone (SPIFFE) Specifications," Cloud Native Computing Foundation, 2024. [Online]. Available: https://spiffe.io/docs/latest/spiffe-about/overview/

[10] D. Hardt, "The OAuth 2.0 Authorization Framework," RFC 6749, Internet Engineering Task Force, Oct. 2012. doi: 10.17487/RFC6749.

[11] M. Jones, J. Bradley, and N. Sakimura, "JSON Web Token (JWT)," RFC 7519, Internet Engineering Task Force, May 2015. doi: 10.17487/RFC7519.

[12] R. Chandramouli and Z. Zhu, "Attribute-Based Access Control for Microservices-Based Applications Using a Service Mesh," NIST Special Publication 800-204B, Aug. 2021. doi: 10.6028/NIST.SP.800-204B.

[13] M. Dworkin, "Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC," NIST Special Publication 800-38D, Nov. 2007. doi: 10.6028/NIST.SP.800-38D.

[14] Amazon Web Services, "Envelope Encryption," AWS Key Management Service Developer Guide, 2024. [Online]. Available: https://docs.aws.amazon.com/kms/latest/developerguide/kms-cryptography.html

[15] Invariant Labs, "MCP Security Notification: Tool Poisoning Attacks," Apr. 1, 2025. [Online]. Available: https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks

[16] OWASP Foundation, "OWASP MCP Top 10," 2025, beta project. [Online]. Available: https://owasp.org/www-project-mcp-top-10/

[17] Model Context Protocol, "Authorization," specification version 2025-03-26. [Online]. Available: https://modelcontextprotocol.io/specification/2025-03-26/basic/authorization

[18] Docker, Inc., "MCP Gateway," open-source project documentation. [Online]. Available: https://github.com/docker/mcp-gateway

[19] OWASP Foundation, "SQL Injection Prevention Cheat Sheet." [Online]. Available: https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html

[20] swisskyrepo, "PayloadsAllTheThings: SQL Injection." [Online]. Available: https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/SQL%20Injection