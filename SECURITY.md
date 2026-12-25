# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| `1.2.x` (`main`) | Yes |

## Reporting a Vulnerability

Please **do not** open public GitHub issues for suspected security vulnerabilities (including authentication bypasses, RBAC scope leaks, JQL/SQL guardrail evasions, or secret redaction issues).

Instead, report vulnerabilities privately by emailing **raheemmohammed.dev@gmail.com** with:

1. A clear description of the vulnerability and affected component (for example, `AuthMiddleware`, JQL/SQL guardrail pipeline, rate limiter, or audit redaction).
2. Minimal reproduction steps or a proof-of-concept request payload.
3. Expected vs. actual security behavior and potential impact.

You will receive an acknowledgment within **48 hours**, followed by an assessment and remediation timeline once reproduced.

## Security Architecture & Deployment Baseline

Production deployments should verify the following baseline controls before exposing the gateway:

* **Fail-Closed Tool Activation:** Keep `TOOL_REGISTRY_FAIL_CLOSED=true` (default) so unregistered or unverifiable tools are denied.
* **Strong Authentication:** Mode 1 requires a JWT by default (`JWT_AUTH_ENABLED=true`, `JWT_REQUIRED=true`) with an explicit `JWT_ISSUER`, `JWT_AUDIENCE` (`JWT_VERIFY_AUD=true`), and single-family signing algorithms (`JWT_ALGORITHMS`). `JWT_REQUIRED=false` is a local-development/test opt-out only. Never enable legacy local loopback mode in production.
* **Warehouse SQL Allowlists:** Configure explicit `SQL_ALLOWED_TABLES` and `SQL_ALLOWED_IDENTIFIERS` allowlists alongside read-only database service accounts.
* **Shared Rate Governance:** Use `RATE_LIMIT_BACKEND=redis` when running multiple gateway workers or replicas so sliding-window quotas are enforced cluster-wide.
* **Audit Integrity & Encryption:** Enable `STRICT_AUDIT_MODE=true` for fail-closed audit persistence and `ENCRYPTION_ENABLED=true` with AWS KMS (`KMS_KEY_ID`) for envelope encryption of stored credentials.