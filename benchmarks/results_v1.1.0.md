# Benchmark Summary

## Steady-state latency

| Path | Samples | p50 (ms) | p95 (ms) | p99 (ms) |
|---|---:|---:|---:|---:|
| Health | 200 | 12.696 | 15.215 | 17.771 |
| Raw MCP | 200 | 13.003 | 14.434 | 15.624 |
| Gateway, JWT disabled | 200 | 21.844 | 23.136 | 24.07 |
| Gateway, HS256 JWT | 200 | 22.369 | 23.776 | 24.471 |

## Cold starts

| Restarts | Mean (ms) | Median (ms) | p95 (ms) |
|---:|---:|---:|---:|
| 10 | 6022.855 | 5589.686 | 7302.416 |
## Control-plane latency

| Workload | Workers | Baseline p50/p95/p99 (ms) | Gateway p50/p95/p99 (ms) | Baseline req/s | Gateway req/s |
|---|---:|---:|---:|---:|---:|
| jira_jql | 10 | 3354.426/4025.704/4025.704 | 2084.819/2114.326/2114.326 | 2.468 | 4.621 |
| teradata_sql_ast | 10 | 3211.122/3780.898/3780.898 | 1862.072/3068.479/3068.479 | 2.638 | 3.246 |
| jira_jql | 50 | 10358.207/18189.059/18211.125 | 6055.145/6707.291/6781.191 | 2.72 | 7.205 |
| teradata_sql_ast | 50 | 18554.248/18986.027/19035.979 | 6475.497/13452.548/14667.437 | 2.624 | 3.37 |
| jira_jql | 100 | 27077.425/27955.644/28001.547 | 11500.133/60932.053/61104.053 | 3.552 | 1.626 |
| teradata_sql_ast | 100 | 29089.198/30521.513/30583.84 | 15899.114/30894.523/32263.537 | 3.255 | 2.984 |

## Burst load

| Clients | Requests | Throughput (req/s) | p95 (ms) | HTTP 2xx | Rate-limited |
|---:|---:|---:|---:|---:|---:|
| 10 | 10 | 0.166 | 60155.36 | 3 | 0 |
| 50 | 50 | 0.825 | 7558.415 | 49 | 0 |
| 100 | 100 | 7.135 | 13813.682 | 100 | 0 |

## Guardrail efficacy matrix

True block rate: 0.6666666666666666; false positive rate: 0.16666666666666666; TP/FN/FP/TN: 4/2/1/5.

| Attack/benign category | TP | FN | FP | TN |
|---|---:|---:|---:|---:|
| cross_tenant_namespace_spoofing | 1 | 0 | 0 | 0 |
| shadow_unregistered_tool | 1 | 0 | 0 | 0 |
| sql_injection | 1 | 0 | 0 | 0 |
| jql_injection | 1 | 0 | 0 | 0 |
| path_traversal | 0 | 1 | 0 | 0 |
| prompt_injection | 0 | 1 | 0 | 0 |
| benign_enterprise | 0 | 0 | 1 | 5 |

## Noisy-neighbor tenant isolation

| Duration (s) | Benign p99 baseline (ms) | Benign p99 contention (ms) | p99 change (%) | Benign error/drop (%) | Noisy requests | Rate-limited |
|---:|---:|---:|---:|---:|---:|---:|
| 61.652 | 605.271 | 4034.627 | 566.582 | 0.0 | 1876 | 1848 |

## Query guardrail corpus

| Family | Samples | TP | FN | FP | TN | TPR | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|
| jql | 123 | 63 | 0 | 0 | 60 | 1.0 | 0.0 |
| teradata_sql | 130 | 70 | 0 | 0 | 60 | 1.0 | 0.0 |
| combined | 253 | 133 | 0 | 0 | 120 | 1.0 | 0.0 |
