///|
test "text detection is deterministic and removes common identifiers" {
  let input = "Bearer abc.def.ghi for alice@example.com from 203.0.113.42"
  let first = @traceveil.sanitize_text(input)
  let second = @traceveil.sanitize_text(input)
  assert_eq(first, second)
  assert_false(first.contains("abc.def.ghi"))
  assert_false(first.contains("alice@example.com"))
  assert_false(first.contains("203.0.113.42"))
  assert_true(first.contains("Bearer [REDACTED:authorization:"))
  assert_true(first.contains("[REDACTED:email:"))
  assert_true(first.contains("[REDACTED:ip-address:"))
}

///|
test "url sanitizer keeps routing data and redacts credentials" {
  let input = "https://api.example.com/v1/orders?access_token=secret-token&page=2#rows"
  let output = @traceveil.sanitize_url(input)
  assert_true(output.has_prefix("https://api.example.com/v1/orders?"))
  assert_true(output.contains("access_token=[REDACTED:query-secret:"))
  assert_true(output.contains("&page=2#rows"))
  assert_false(output.contains("secret-token"))
}

///|
test "url sanitizer covers user info and oauth fragments" {
  let input = "https://user:pass@api.example.com/callback?page=2#access_token=fragment-secret&state=ok"
  let output = @traceveil.sanitize_url(input)
  assert_true(output.contains("https://[REDACTED:url-credential:"))
  assert_true(output.contains("@api.example.com/callback?page=2"))
  assert_true(output.contains("#access_token=[REDACTED:query-secret:"))
  assert_true(output.contains("&state=ok"))
  assert_false(output.contains("user:pass"))
  assert_false(output.contains("fragment-secret"))
}

///|
test "HAR sanitizer retains shape and removes sensitive values" {
  let source =
    #|{"log":{"version":"1.2","creator":{"name":"test","version":"1"},"entries":[{"startedDateTime":"2026-12-09T10:00:00Z","time":10,"request":{"method":"GET","url":"https://api.example.com/items?token=query-secret-value&limit=10","httpVersion":"HTTP/1.1","cookies":[{"name":"sid","value":"cookie-secret"}],"headers":[{"name":"Authorization","value":"Bearer header-secret"}],"queryString":[{"name":"token","value":"query-secret-value"},{"name":"limit","value":"10"}],"headersSize":10,"bodySize":0},"response":{"status":200,"statusText":"OK","httpVersion":"HTTP/1.1","cookies":[],"headers":[{"name":"Set-Cookie","value":"sid=response-secret"}],"content":{"size":48,"mimeType":"application/json","text":"{\"email\":\"alice@example.com\",\"api_key\":\"body-key\"}"},"redirectURL":"","headersSize":10,"bodySize":48},"cache":{},"timings":{"send":0,"wait":8,"receive":2},"serverIPAddress":"198.51.100.23"}]}}
  let result = @traceveil.sanitize_har(source, source_name="fixture.har")
  let output = result.sanitized_har()
  assert_eq(result.entry_count(), 1)
  assert_true(result.redaction_count() >= 7)
  assert_false(output.contains("header-secret"))
  assert_false(output.contains("cookie-secret"))
  assert_false(output.contains("query-secret-value"))
  assert_false(output.contains("body-key"))
  assert_false(output.contains("alice@example.com"))
  assert_false(output.contains("198.51.100.23"))
  assert_true(output.contains("limit"))
  assert_true(output.contains("status"))
  assert_true(output.contains("200"))
  assert_true(output.contains("[REDACTED:authorization:"))
  assert_true(output.contains("[REDACTED:cookie:"))
  assert_true(output.contains("[REDACTED:query-secret:"))
  assert_true(output.contains("[REDACTED:body-secret:"))
}

///|
test "drop body policy replaces payload text" {
  let source =
    #|{"log":{"entries":[{"request":{"url":"https://example.com/","headers":[],"queryString":[],"cookies":[],"postData":{"mimeType":"application/json","text":"{\"password\":\"secret\"}"},"headersSize":0,"bodySize":0},"response":{"status":200,"headers":[],"cookies":[],"content":{"mimeType":"application/json","text":"secret body"},"headersSize":0,"bodySize":11},"timings":{}}]}}
  let options = @traceveil.RedactionOptions::new(body_policy=@traceveil.Drop)
  let result = @traceveil.sanitize_har(source, options~)
  let output = result.sanitized_har()
  assert_false(output.contains("secret body"))
  assert_false(output.contains("\\\"password\\\""))
  assert_true(output.contains("[REDACTED:body]"))
}

///|
test "markdown report does not expose original secrets" {
  let source =
    #|{"log":{"entries":[{"request":{"url":"https://example.com/?api_key=very-secret","headers":[],"queryString":[],"cookies":[],"headersSize":0,"bodySize":0},"response":{"status":200,"headers":[],"cookies":[],"content":{"mimeType":"text/plain","text":""},"headersSize":0,"bodySize":0},"timings":{}}]}}
  let result = @traceveil.sanitize_har(source)
  assert_false(result.report().contains("very-secret"))
  assert_true(result.report().contains("query-secret"))
  assert_true(
    result
    .report()
    .contains("TraceVeil is a deterministic best-effort sanitizer"),
  )
}
