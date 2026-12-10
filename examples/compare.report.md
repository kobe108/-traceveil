# TraceVeil HAR comparison

- Baseline: `examples/compare-baseline.har`
- Candidate: `examples/compare-candidate.har`
- Baseline entries: 3
- Candidate entries: 3
- Result: **changed**

- Changes: 4 (1 added, 1 removed, 1 status, 1 duration)

| Change | Method | Host | Path | Status | Time |
|---|---|---|---|---|---|
| status-changed | GET | `api.example.com` | `/orders` | 200 → 503 | 100 ms → 420 ms |
| duration-changed | GET | `api.example.com` | `/orders` | 200 → 503 | 100 ms → 420 ms |
| removed | GET | `api.example.com` | `/legacy` | 200 → — | 30 ms → — |
| added | GET | `api.example.com` | `/v2/orders` | — → 200 | — → 35 ms |

> Request matching uses method, host, and path without query parameters. Duration changes are reported when the absolute difference is at least 20 ms and 20% of the baseline.
