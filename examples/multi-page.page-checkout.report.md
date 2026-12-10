# TraceVeil privacy report

- Source: `examples/multi-page.har`
- Selection: `page: page_checkout`
- HAR entries: 2
- Findings: 5
- Severity: 4 high, 1 medium, 0 low
- Result: **redaction performed**

| # | Severity | Category | HAR path | Replacement |
|---|---|---|---|---|
| 1 | high | query-secret | `log.entries[0].request.url` | `https://api.example.com/checkout?token=[REDACTED:query-secret:2117411852]` |
| 2 | high | query-secret | `log.entries[0].request.queryString[0].value` | `[REDACTED:query-secret:2117411852]` |
| 3 | medium | email | `log.entries[0].request.postData.text.email` | `[REDACTED:email:1797998562]` |
| 4 | high | query-secret | `log.entries[1].request.url` | `https://api.example.com/orders/latest?access_token=[REDACTED:query-secret:1570569729]` |
| 5 | high | query-secret | `log.entries[1].request.queryString[0].value` | `[REDACTED:query-secret:1570569729]` |

> TraceVeil is a deterministic best-effort sanitizer. Review the output before publishing it; it cannot prove that every secret has been removed.
