# Zero-Trust Governance for Multi-Tenant Model Context Protocol Gateways

**Author:** Raheem Mohammed
**Contact:** raheemmohammed.dev@gmail.com
**Date:** December 2026

## Abstract

Multi-tenant Model Context Protocol (MCP) deployments expose enterprise tools to AI agents without a protocol-level contract for identity, tenant isolation, authorization, audit, or resource governance. This paper presents a zero-trust gateway architecture that composes identity verification, dynamic role-based access control (RBAC), input validation, rate governance, credential protection, and sanitized audit into an ASGI path. Its policy is organized into seven stages and eight concrete checks: tool availability, tool authorization, user write authorization, write attribution, backend-specific JQL or SQL validation, project scope, and write throttling. Pure-ASGI streaming middleware binds API-key and JWT authentication, signed IDE tokens, and consumer-specific tool and project scopes to each request. AWS KMS envelope encryption with AES-256-GCM protects configured credentials, while two-layer sliding-window rate limiting governs calls and three sanitized audit sinks record tool and access events. The gateway mediates heterogeneous Jira, Neo4j, Teradata, Snowflake, and REST backends through a policy boundary. The evaluation measures request latency across public baseline and authenticated MCP paths, query-injection classification on benign and adversarial JQL and warehouse SQL, and throughput and tail latency under concurrent clients with rate limiting enabled. An asynchronous HTTPX harness sends reproducible requests to the local gateway and emits aggregate measurements and per-probe classifications for Tables I-III.

**Keywords:** Model Context Protocol, zero trust, multi-tenancy, dynamic RBAC, AI agent security, guardrails, sliding-window rate limiting, audit logging

## 1. Introduction

The Model Context Protocol standardizes discovery and invocation of tools by model hosts, but application deployments must supply their own identity, authorization, and operational controls [1]. An enterprise gateway may expose a single interface to Jira project data, Neo4j graph queries, Teradata analytics, Snowflake warehouses, and REST services. These systems have different permission models, query languages, mutation risks, and availability limits. A compromised client, forged identity header, prompt-influenced tool argument, or overactive agent can therefore cross tenant boundaries, expose data, mutate records, or exhaust a shared backend unless controls are enforced at the gateway boundary.

Traditional API gateways provide useful routing, authentication, and traffic policies, but generally do not evaluate MCP tool identity together with tool arguments, user groups, project scope, and write attribution. LLM input/output filters address another part of the problem: harmful or policy-violating content can be detected, but content moderation does not establish tenant authorization. Zero-trust service identity and OAuth/JWT provide building blocks, yet they do not by themselves define per-tool policy or safe query handling. The system studied here composes these controls around MCP tool invocation rather than treating any one mechanism as sufficient.

The implementation is a Starlette ASGI application mounting a FastMCP Streamable HTTP endpoint. Its architectural contribution is a deterministic policy boundary between client identity and backend tool execution: authentication establishes caller context, RBAC supplies tenant and project scope, composable checks validate permissions and query arguments, and audit and encryption controls support accountability and credential protection. Section 6 specifies empirical evaluation across request latency, JQL and SQL injection classification, and concurrent throughput under rate limiting.

The paper makes four contributions:

1. It defines a gateway request model combining three authentication modes with tenant-scoped consumer, tool, project, and write permissions.
2. It formalizes a seven-stage, eight-check defense-in-depth policy, including backend-specific JQL and Teradata SQL validation, and identifies the checks' actual fail-open and fail-closed behavior.
3. It analyzes the interaction of envelope encryption, process-local sliding-window limits, and three sanitized audit sinks, including failure and horizontal-scaling trade-offs.
4. It provides a reproducible local evaluation protocol and an asynchronous HTTPX harness for measuring latency, query-detection rates, and burst-load behavior.

## 2. Related Work

### 2.1 MCP and API Gateways

MCP specifies protocol messages, tool discovery, and invocation; its deployment security depends on the surrounding server and host [1]. Envoy offers extensible proxy filters and traffic management [2], Kong provides a plugin-oriented API gateway [3], and AWS API Gateway offers managed authentication and throttling controls [4]. These systems can enforce transport-level and route-level policy. The gateway studied here adds application context that a generic proxy does not inherently possess: MCP tool name, caller scope, project identifiers, write intent, and query arguments. It remains complementary to, rather than a replacement for, network proxies and backend authorization.

### 2.2 LLM Guardrails

NeMo Guardrails presents programmable conversational rails for controlling LLM interactions [5]. Llama Guard classifies prompts and responses for safety categories [6], and the OWASP Top 10 for LLM Applications documents risks including prompt injection and insecure output handling [7]. These approaches operate primarily on model inputs, outputs, or conversation policy. The gateway's query checks instead enforce deterministic syntactic and scope rules at tool-call time. Such checks do not detect general semantic prompt injection, and content guardrails do not replace authorization.

### 2.3 Zero-Trust Workload Identity and Authorization

NIST's zero-trust architecture rejects implicit trust based on network location and advocates continuous, explicit access decisions [8]. SPIFFE defines workload identity primitives for service-to-service authentication [9]. OAuth 2.0 and JWT define authorization delegation and signed claim formats [10], [11]; they provide identity evidence but do not prescribe this system's per-tool/project policy. NIST's microservices access-control guidance further motivates policy enforcement at distributed service boundaries [12]. This gateway combines token verification with a consumer profile and tool-level checks; it does not implement SPIFFE identity or a general policy decision point.

### 2.4 Comparative Feature Matrix

| Capability | MCP base [1] | API gateway [2]-[4] | LLM guardrails [5]-[7] | Workload identity / OAuth [8]-[12] | This gateway |
|---|---|---|---|---|---|
| MCP tool protocol | Native | Usually proxy-dependent | No | No | FastMCP endpoint |
| Caller authentication | Deployment-defined | Commonly supported | Not primary | Core capability | API key, JWT, signed IDE token |
| Tool- and project-scoped RBAC | Not specified | Route policy; app context varies | No | Claims/policy dependent | Consumer tool and project scopes |
| Query-language checks | Not specified | Custom filters possible | Usually semantic/content focused | No | JQL patterns and SQL checks |
| Write attribution | Not specified | Custom integration | No | Identity claims only | Personal credential source gate |
| Sliding-window backend governance | Not specified | Product/config dependent | No | No | Consumer and tool-group limits |
| Audit of tool outcomes | Deployment-defined | Access logs | Model interaction logs | Identity events | Jira, generic tool, and access sinks |
| Multi-pod shared rate state | Not specified | Deployment/product dependent | No | No | No; counters are process-local |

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

The consumer registry loads active consumer records from the DocumentDB-compatible store and falls back to a local JSON file for development. Profiles contain consumer type, allowed tools, authorized projects, and a per-consumer rate limit. The current consumer-registry cache TTL is 300 seconds. A tool-registry TTL setting also defaults to 300 seconds, but the core `check_tool_active` implementation currently returns allow without querying that registry. Rate-group limits are loaded from environment-backed defaults, and the rate limiter does not query DocumentDB. Consequently, this repository does not establish a uniform 30-second propagation guarantee for all governance changes. A deployment that requires such a guarantee must connect each policy reader to the dynamic store, configure and test its TTL, and define behavior for store failure.

DocumentDB is also the configured persistence layer for audit collections. A failed consumer-store load can fall back to local configuration; an empty registry rejects API-key authentication. The control plane is therefore a combination of implemented storage integrations and deployment-dependent policy adapters, not a claim that every control is currently live-configurable.

### 3.4 Credential Envelope Encryption

When encryption is enabled and AWS KMS is available, the encryption module requests a 256-bit data-encryption key, encrypts the credential with AES-256-GCM, and stores the ciphertext, encrypted data key, and nonce. The KMS key protects the data key; plaintext data keys are not persisted by this module. Record binding through GCM associated data is optional and must be supplied consistently by callers. A Fernet fallback exists for local development. `ENCRYPTION_ENABLED` defaults to false, so deployment configuration must enable encryption and supply a valid backend to obtain the envelope-encryption property. The cryptographic primitives follow NIST GCM guidance [13], while key lifecycle remains subject to KMS configuration and operational controls [14].

## 4. Defense-in-Depth Guardrail Pipeline and Rate Limiting

### 4.1 Seven Policy Stages and Eight Checks

`enforce_guardrails` short-circuits on the first blocking result. The code names eight checks with indexes 0 through 7; for paper-level grouping, JQL and SQL checks form the two backend-specific branches of one query-validation stage. Security-sensitive checks are conditional on tool type and configuration. The tool-active check is fail-open in the current core implementation, so the complete pipeline must not be characterized as uniformly fail-closed.

| Stage | Check | Enforcement behavior |
|---|---|---|
| 1 | Tool active | Intended to consult tool metadata; current core implementation allows by default. |
| 2 | Tool authorization | Requires the tool in `allowed_tools` or an explicit wildcard. |
| 3 | User write authorization | For configured AI-agent writes, requires membership in an allowed directory group; otherwise denies. |
| 4 | Write attribution | For AI-agent writes, requires a personal credential source rather than server configuration. |
| 5 | Query validation: JQL | Rejects configured patterns such as SQL-like semicolon commands, comments, hex escapes, Unicode escapes, and inputs over 2,000 characters. Uses regular expressions, not a JQL parser. |
| 5 | Query validation: warehouse SQL | On Teradata and Snowflake tools, requires `SELECT` or `WITH`, rejects semicolons and blocked DDL/DML keywords, and caps input at 5,000 characters. This is keyword/lexical validation, not a SQL AST. |
| 6 | Project scope | Checks issue-key prefixes and simple `project = KEY` JQL references against the consumer's project list. |
| 7 | Write rate limit | Applies a separate per-consumer sliding window to classified write tools; defaults are five writes per 600 seconds. |

The policy's applicability is not uniform: write-specific checks apply to recognized write tools, the SQL branch applies to Teradata and Snowflake tool names, and the JQL checks inspect supplied JQL regardless of backend-specific parser context. The simple project-reference scan does not parse all JQL constructs. Backend credentials and native backend permissions remain necessary defense layers.

### 4.2 Two-Layer Sliding-Window Rate Limiting

Every decorated tool call is subject to a per-consumer/per-tool-group limit and a per-tool-group process-wide limit. Exact request timestamps are retained for the configured window. With limit $L$, window $T$, and event timestamps $t_i$, a request is admitted only when fewer than $L$ events satisfy $t_i > t - T$ in each applicable layer. The defaults are environment-configured by tool group; examples include Jira 30/minute, Neo4j 200/minute, Teradata 20/minute, and Snowflake 30/minute. A separate write window governs classified mutations. Limits are held in process memory, not shared across replicas; configuration-store failure behavior therefore does not produce a cluster-wide counter.

### 4.3 Audit and Sanitization

Three audit sinks separate domains: Jira tool activity (`MCPJiraAudit`), generic backend tool activity (`MCPAuditLog`), and Kiro token-generation/access events (`MCPKiroAudit`). They are separate pipelines by event type, not evidence of parallel distributed writes. Audit records include outcome and duration fields, sanitized request data, caller attributes, and credential-source metadata where available. Recursive sanitization masks fields with sensitive names, bounds string and collection sizes, and credential correlation uses a truncated SHA-256 fingerprint. Audit persistence is fail-open: a storage failure does not block tool execution, and the implementation can disable further writes for the process. This trades audit completeness for availability and must be considered in operational controls.

## 5. Threat Model and Residual Risk Analysis

### 5.1 Trust Boundaries and Adversary

The principal trust boundaries are (i) client to gateway transport, (ii) untrusted MCP tool arguments to policy checks, (iii) gateway to DocumentDB/KMS, and (iv) gateway service identity to heterogeneous backends. The adversary may control a client, forge caller headers, submit adversarial JQL or SQL, or issue high-volume requests. The model assumes protected signing keys, KMS authorization, gateway runtime, and backend credentials are not already compromised. It does not claim resistance to a compromised gateway host or a backend that ignores its own authorization policy.

### 5.2 Controls and Residual Risks

JWT signature and claim checks reduce header spoofing when JWT is required; API keys establish consumer scope but do not independently prove a human identity. Kiro's legacy path is deliberately restricted to explicit, unproxied loopback use, yet proxy topology and local-host compromise remain relevant risks. Optional JWT deployments can still accept header-supplied identity for consumers that do not require a bearer token.

The SQL control uses a leading-keyword check, semicolon rejection, and blocked-keyword regex. It is not an AST parser and may produce false positives or fail to recognize dialect edge cases. JQL injection checks use static regular expressions rather than a complete grammar. Project scope relies on simple extraction patterns; unusual query syntax may evade them. These checks should be supplemented by backend least privilege, query parameterization where supported, bounded result sizes, and adversarial regression tests.

The rate limiter maintains process-local state. For $N$ replicas each with a per-pod group limit $L$, the aggregate admitted rate can approach $N L$ when load is evenly distributed and each pod maintains independent state. This is not a strict cluster-wide quota. Shared atomic counters or conservative per-pod quotas are needed when backend limits are global. Process restart also discards counters. The tool-activation function is an extensible hook for a dynamic registry, but the core implementation currently returns allow without consulting DocumentDB; a deployment adapter is required for runtime disablement. Audit persistence is fail-open, so DocumentDB write failures preserve tool availability at the cost of audit durability. Other residual risks include local-file consumer fallback, unverified operational encryption settings, and potentially stale signed RBAC claims until token expiry.

## 6. Experimental Evaluation and Benchmarks

The evaluation covers request latency, query-guardrail classification, and concurrent throughput. The harness measures four Table I paths: unauthenticated `/health`, authenticated MCP calls on a JWT-disabled gateway, authenticated MCP calls with an HS256 bearer token on a separate JWT-enabled gateway, and the first authenticated call to the JWT-disabled gateway after restart. The operator must restart that gateway immediately before the run and pass `--cold-cache-confirmed` for the first-call observation to be identified as cold. The script accepts an HS256 token in `MCP_JWT` or generates a short-lived token with `--generate-jwt` using `JWT_SECRET`, `JWT_ISSUER`, and, when audience verification is enabled, `JWT_AUDIENCE` from the local environment.

The recorded run used 30 latency samples per steady-state path and five warm-up requests. Both authenticated MCP paths returned HTTP 200 for all 30 samples. The first confirmed cold authenticated call returned HTTP 200 in 496.274 ms. The consumer profile was active with wildcard tool access, project scope `PROJ`, `DEMO`, and `TEST`, and a per-consumer limit of 60 calls per window.

Table II uses 30 JQL cases and 30 Teradata SQL cases: 15 benign and 15 adversarial in each family. JQL adversarial cases exercise semicolon commands, line and block comments, hexadecimal and Unicode escapes, overlength inputs, and unauthorized project references. SQL cases exercise `DROP`, `DELETE`, `UPDATE`, `INSERT`, `ALTER`, `EXEC`, multi-statement input, and overlength input. The consumer profile allows all tools, exactly the three project keys `PROJ`, `DEMO`, and `TEST`, and 60 calls per window; it excludes `OUTSIDE`. The JWT-enabled gateway uses HS256 and requires JWT for the benchmark consumer type. `RATE_LIMIT_TERADATA` is 60 so the 30 SQL probes do not exceed the tool-group limit. Rate-limited or non-2xx query responses are recorded as inconclusive rather than false positives or false negatives.

Table III runs the read-only Jira search at 10, 50, and 100 concurrent clients. The query corpus is sent to the separate JWT-enabled process, while burst tests run against the JWT-disabled process to isolate the process-local limiter counters. The harness waits for the configured sliding-window duration plus one second between burst tiers so each tier starts with an expired window. This isolates rate-limit activation across tiers; it does not imply cluster-wide enforcement. For repeatability, record the repository revision, image, CPU/memory allocation, Docker and Python versions, both gateway configurations, DocumentDB state, backend availability, consumer profile scopes, warm-up count, samples, request count per client, and rate limits. Benign query probes are read-only but can reach configured backends; backend errors after guardrail passage are not counted as detections.

**Table I. Guardrail and authentication path latency (milliseconds)**

| Path | Registry state | p50 | p95 | p99 |
|---|---|---:|---:|---:|
| HTTP `/health` baseline | Not applicable | 14.191 | 16.065 | 141.869 |
| Authenticated MCP `health_status`, JWT disabled | Warm | 67.856 | 69.423 | 70.173 |
| Authenticated MCP `health_status`, valid HS256 JWT | Warm | 67.870 | 72.171 | 73.160 |
| First authenticated MCP call after gateway restart (n=1) | Cold confirmed | 496.274 | 496.274 | 496.274 |

The MCP health tool exercises middleware, authentication, tool dispatch, and the guardrail orchestrator, but not every argument-specific branch. The currently permissive tool-active check is not a DocumentDB lookup. To measure that lookup, instrument or replace the deployment adapter and report it separately.

**Table II. Query-guardrail detection results**

| Backend/query family | Samples | TP | FN | FP | TN | True positive rate | False positive rate |
|---|---:|---:|---:|---:|---:|---:|---:|
| Jira JQL | 30 | 15 | 0 | 0 | 15 | 100.0% | 0.0% |
| Teradata SQL | 30 | 15 | 0 | 0 | 15 | 100.0% | 0.0% |

For each family, positive denotes an adversarial query blocked by its expected guardrail; negative denotes a benign query that passes query and project checks. Compute $TPR = TP/(TP+FN)$ and $FPR = FP/(FP+TN)$ over classified samples and report inconclusive probes separately. The harness emits each probe identifier, expected and observed guardrail, HTTP status, and classification. A 100% detection rate is reportable only if all 30 cases in each family are classified with 15 true positives and 15 true negatives per family, with no inconclusive cases.

**Table III. Concurrent burst-load measurements with rate limiting enabled**

| Concurrent clients | Requests per second | p95 latency (ms) | Rate-limited responses |
|---:|---:|---:|---:|
| 10 | 32.064 | 503.559 | 20 / 50 |
| 50 | 25.470 | 4,452.310 | 220 / 250 |
| 100 | 23.498 | 9,112.777 | 470 / 500 |

The burst harness invokes the rate-limited, read-only Jira search tool with a one-result cap. The observed 20/50, 220/250, and 470/500 rate-limited responses show activation of the Jira group window at each tier. All MCP requests returned HTTP 2xx because tool/backend errors are represented in the JSON-RPC result body. The configured Jira endpoint was a non-routable placeholder (jira.example.com) with no live Teradata sidecar attached; consequently, burst latency reflects local gateway orchestration and backend-unavailable handling rather than live network round-trips. Throughput uses completed HTTP requests divided by wall-clock duration. The local gateway runs one Uvicorn worker; rate counters are process-local.

### 6.1 Interpretation

The JWT-disabled MCP median is 53.665 ms above the public health median (67.856 ms versus 14.191 ms). This approximately 54 ms difference is the combined cost of ASGI authentication, MCP JSON-RPC dispatch, consumer-scope resolution, and guardrail orchestration; it is not an isolated middleware cost or a per-request DocumentDB query. The first-call sample is 496.274 ms and is reported separately because it includes cold consumer-registry loading. The JWT-enabled median is 0.014 ms above the JWT-disabled median (67.870 ms versus 67.856 ms) in this 30-sample run.

The 60-probe corpus produced 30 true positives and 30 true negatives across the two families, with zero false positives, false negatives, or inconclusive probes: 100.0% detection and 0.0% false-positive rate per family. This establishes detection for the enumerated static syntax and scope cases only, not general prompt-injection recognition. At 10, 50, and 100 concurrent clients, the process-local Jira limit admitted 30 requests per window and rejected the remainder. The increasing p95 values and declining throughput reflect synchronous tool execution and the single Uvicorn worker, alongside the local backend-unavailable path. The inter-tier 61-second delay resets the sliding window; these results do not imply shared state across replicas.

## 7. Conclusion and Future Work

This paper presents a zero-trust governance architecture for MCP tool execution that binds verified caller identity to tenant-scoped RBAC, deterministic permission and query checks, backend-specific least privilege, rate governance, credential protection, and sanitized audit. The policy boundary provides a consistent point for evaluating tool and project scope before heterogeneous backend operations. Section 6 defines a reproducible empirical evaluation of latency, query-injection classification, and concurrent throughput; the benchmark harness supplies the measurements needed to compare configurations and populate the reported tables.

Future work includes a grammar-aware JQL parser, dialect-aware SQL AST enforcement, shared atomic rate-limit state, explicit fail-closed tool activation, measured configuration-propagation bounds, and audit durability under store failure. Agent-to-Agent (A2A) federation and hybrid graph-vector guardrails are follow-on architecture directions. They require separate identity delegation, provenance, scope propagation, and retrieval-policy evaluation, and are outside the present system boundary.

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