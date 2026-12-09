# TraceVeil privacy report

- Source: `examples/sample.har`
- HAR entries: 1
- Findings: 12
- Severity: 8 high, 3 medium, 1 low
- Result: **redaction performed**

| # | Severity | Category | HAR path | Replacement |
|---|---|---|---|---|
| 1 | high | query-secret | `log.entries[0].request.url` | `https://api.example.com/v1/orders?access_token=[REDACTED:query-secret:3692137541]&page=2` |
| 2 | high | cookie | `log.entries[0].request.cookies[0].value` | `[REDACTED:cookie:382396706]` |
| 3 | high | authorization | `log.entries[0].request.headers[0].value` | `[REDACTED:authorization:2370085902]` |
| 4 | high | query-secret | `log.entries[0].request.queryString[0].value` | `[REDACTED:query-secret:3692137541]` |
| 5 | medium | email | `log.entries[0].request.postData.text.email` | `[REDACTED:email:2300885816]` |
| 6 | high | body-secret | `log.entries[0].request.postData.text.password` | `[REDACTED:body-secret:692151651]` |
| 7 | high | cookie | `log.entries[0].response.cookies[0].value` | `[REDACTED:cookie:2574560597]` |
| 8 | high | cookie | `log.entries[0].response.headers[0].value` | `[REDACTED:cookie:3361627975]` |
| 9 | medium | email | `log.entries[0].response.content.text.customer.email` | `[REDACTED:email:2300885816]` |
| 10 | medium | ip-address | `log.entries[0].response.content.text.customer.last_ip` | `[REDACTED:ip-address:704263149]` |
| 11 | high | body-secret | `log.entries[0].response.content.text.api_key` | `[REDACTED:body-secret:2381851898]` |
| 12 | low | server-identifier | `log.entries[0].serverIPAddress` | `[REDACTED:server-identifier:712728065]` |

> TraceVeil is a deterministic best-effort sanitizer. Review the output before publishing it; it cannot prove that every secret has been removed.
