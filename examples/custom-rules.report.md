# TraceVeil privacy report

- Source: `examples/custom-rules.har`
- Selection: `all`
- HAR entries: 1
- Findings: 7
- Fingerprint: sha256-prefix (8 hex characters)
- Severity: 5 high, 2 medium, 0 low
- Result: **redaction performed**

| # | Severity | Category | HAR path | Replacement |
|---|---|---|---|---|
| 1 | high | custom-rule | `log.entries[0].request.url` | `https://api.example.com/accounts?token=public-token&customer_token=[REDACTED:custom-rule:36f03983]&trace_id=trace-123` |
| 2 | high | custom-rule | `log.entries[0].request.headers[1].value` | `[REDACTED:custom-rule:6c80f6d8]` |
| 3 | high | custom-rule | `log.entries[0].request.queryString[1].value` | `[REDACTED:custom-rule:36f03983]` |
| 4 | high | custom-rule | `log.entries[0].request.postData.text.account_number` | `[REDACTED:custom-rule:a9b0ce90]` |
| 5 | high | body-secret | `log.entries[0].request.postData.text.password` | `[REDACTED:body-secret:5f6e12fc]` |
| 6 | medium | email | `log.entries[0].request.postData.text.contact` | `[REDACTED:email:ff8d9819]` |
| 7 | medium | ip-address | `log.entries[0].request.postData.text.last_ip` | `[REDACTED:ip-address:17af1cf3]` |

> TraceVeil is a deterministic best-effort sanitizer. Review the output before publishing it; it cannot prove that every secret has been removed.
