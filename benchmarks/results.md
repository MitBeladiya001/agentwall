# AgentWall Benchmark Results

Measured on **linux-x64** (Node `v24.13.1`) at `2026-12-30T09:22:24.255Z`.
Reproduce with `npm run bench`.

## Detection & Redaction Accuracy

| Suite | Samples | TP | FP | TN | FN | Precision | Recall | F1 | Accuracy |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Tool poisoning (`high`) | 32 | 16 | 0 | 16 | 0 | 100.0% | 100.0% | 100.0% | 100.0% |
| Prompt injection (`>= 0.7`) | 40 | 20 | 0 | 20 | 0 | 100.0% | 100.0% | 100.0% | 100.0% |
| Secret redaction | 23 | 13 | 0 | 10 | 0 | 100.0% | 100.0% | 100.0% | 100.0% |
| PII redaction | 8 | 4 | 0 | 4 | 0 | 100.0% | 100.0% | 100.0% | 100.0% |

## Per-Message Latency Overhead

| Operation | Iterations | Mean (ms) | p50 (ms) | p95 (ms) | p99 (ms) |
| --- | ---: | ---: | ---: | ---: | ---: |
| hashTool (canonical + SHA-256) | 2000 | 0.0056 | 0.0034 | 0.0055 | 0.0126 |
| scanTool (metadata poisoning) | 2000 | 0.0045 | 0.0039 | 0.0071 | 0.0078 |
| detectInjection (heuristics + NB) | 1000 | 0.0113 | 0.0088 | 0.0198 | 0.0333 |
| redactText (secrets) | 2000 | 0.0028 | 0.0024 | 0.0037 | 0.0066 |
| redactText (secrets + PII) | 2000 | 0.0037 | 0.0032 | 0.0051 | 0.0077 |
| Session full round-trip (policy + guards + SQLite) | 500 | 0.0581 | 0.0498 | 0.0860 | 0.2304 |
