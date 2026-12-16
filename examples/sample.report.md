# TraceVeil privacy report

- Source: `examples/sample.har`
- Selection: `all`
- HAR entries: 1
- Findings: 12
- Fingerprint: sha256-prefix (8 hex characters)
- Severity: 8 high, 3 medium, 1 low
- Result: **redaction performed**

| # | Severity | Category | HAR path | Replacement |
|---|---|---|---|---|
| 1 | high | query-secret | `log.entries[0].request.url` | `https://api.example.com/v1/orders?access_token=[REDACTED:query-secret:f0a15e11]&page=2` |
| 2 | high | cookie | `log.entries[0].request.cookies[0].value` | `[REDACTED:cookie:beba6015]` |
| 3 | high | authorization | `log.entries[0].request.headers[0].value` | `[REDACTED:authorization:2157f8e0]` |
| 4 | high | query-secret | `log.entries[0].request.queryString[0].value` | `[REDACTED:query-secret:f0a15e11]` |
| 5 | medium | email | `log.entries[0].request.postData.text.email` | `[REDACTED:email:ff8d9819]` |
| 6 | high | body-secret | `log.entries[0].request.postData.text.password` | `[REDACTED:body-secret:87cbebfe]` |
| 7 | high | cookie | `log.entries[0].response.cookies[0].value` | `[REDACTED:cookie:06fe9d5f]` |
| 8 | high | cookie | `log.entries[0].response.headers[0].value` | `[REDACTED:cookie:ddf31d6a]` |
| 9 | medium | email | `log.entries[0].response.content.text.customer.email` | `[REDACTED:email:ff8d9819]` |
| 10 | medium | ip-address | `log.entries[0].response.content.text.customer.last_ip` | `[REDACTED:ip-address:17af1cf3]` |
| 11 | high | body-secret | `log.entries[0].response.content.text.api_key` | `[REDACTED:body-secret:a7dc1386]` |
| 12 | low | server-identifier | `log.entries[0].serverIPAddress` | `[REDACTED:server-identifier:bfeb4c61]` |

> TraceVeil is a deterministic best-effort sanitizer. Review the output before publishing it; it cannot prove that every secret has been removed.
