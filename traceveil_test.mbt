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
test "redaction fingerprint uses stable sha256 prefix" {
  assert_eq(
    @traceveil.sanitize_text("Bearer hello"),
    "Bearer [REDACTED:authorization:2cf24dba]",
  )
}

///|
test "hmac marker is deterministic and key scoped" {
  let keyed = @traceveil.RedactionOptions::new(
    marker_key=Some("0123456789abcdef"),
  )
  let other = @traceveil.RedactionOptions::new(
    marker_key=Some("fedcba9876543210"),
  )
  let first = @traceveil.sanitize_text("Bearer hello", options=keyed)
  let second = @traceveil.sanitize_text("Bearer hello", options=keyed)
  let different = @traceveil.sanitize_text("Bearer hello", options=other)
  assert_eq(first, "Bearer [REDACTED:authorization:713ba20d2e5fdfbc]")
  assert_eq(first, second)
  assert_true(different != first)
  assert_true(different.has_prefix("Bearer [REDACTED:authorization:"))
  assert_true(different.contains("]"))
}

///|
test "keyed HAR redaction records mode without exposing the key" {
  let source =
    #|{"log":{"entries":[{"request":{"url":"https://api.example.com/?token=keyed-secret","headers":[],"queryString":[],"cookies":[],"headersSize":0,"bodySize":0},"response":{"status":200,"headers":[],"cookies":[],"content":{"mimeType":"text/plain","text":""},"headersSize":0,"bodySize":0},"timings":{}}]}}
  let key = "0123456789abcdef"
  let options = @traceveil.RedactionOptions::new(marker_key=Some(key))
  let first = @traceveil.sanitize_har(source, source_name="keyed.har", options~)
  let second = @traceveil.sanitize_har(
    source,
    source_name="keyed.har",
    options~,
  )
  assert_eq(first.sanitized_har(), second.sanitized_har())
  assert_true(first.marker_mode() == @traceveil.Hmac)
  assert_eq(first.fingerprint_length(), 16)
  assert_true(
    first.report().contains("Fingerprint: hmac-sha256 (16 hex characters)"),
  )
  let verification = @traceveil.verify_har(
    first.sanitized_har(),
    source_name="keyed.har",
    options~,
  )
  assert_true(verification.is_clean())
  let receipt = first.receipt_json(output_name="keyed.safe.har")
  assert_true(receipt.contains("\"marker_mode\": \"hmac-sha256\""))
  assert_true(receipt.contains("\"fingerprint_length\": 16"))
  assert_false(receipt.contains(key))
  assert_false(first.report().contains(key))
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
test "drop body policy is idempotent and verifies clean" {
  let source =
    #|{"log":{"entries":[{"request":{"url":"https://example.com/","headers":[],"queryString":[],"cookies":[],"postData":{"mimeType":"text/plain","text":"drop-request-secret"},"headersSize":0,"bodySize":20},"response":{"status":200,"headers":[],"cookies":[],"content":{"mimeType":"text/plain","text":"drop-response-secret"},"headersSize":0,"bodySize":21},"timings":{}}]}}
  let options = @traceveil.RedactionOptions::new(body_policy=@traceveil.Drop)
  let first = @traceveil.sanitize_har(source, options~)
  let sanitized = first.sanitized_har()
  assert_eq(first.redaction_count(), 2)
  assert_false(sanitized.contains("drop-request-secret"))
  assert_false(sanitized.contains("drop-response-secret"))
  assert_true(sanitized.contains("[REDACTED:body]"))

  let second = @traceveil.sanitize_har(sanitized, options~)
  assert_true(second.is_clean())
  assert_eq(second.sanitized_har(), sanitized)
  let verification = @traceveil.verify_har(sanitized, options~)
  assert_true(verification.is_clean())
  assert_true(verification.verification_report().contains("**PASS**"))
}

///|
test "keep body policy retains harmless text but redacts explicit fields" {
  let source =
    #|{"log":{"entries":[{"request":{"url":"https://example.com/","headers":[],"queryString":[],"cookies":[],"postData":{"mimeType":"application/json","text":"{\"password\":\"body-password-secret\",\"email\":\"alice@example.com\",\"request_id\":\"req-123\"}"},"headersSize":0,"bodySize":0},"response":{"status":200,"headers":[],"cookies":[],"content":{"mimeType":"text/plain","text":""},"headersSize":0,"bodySize":0},"timings":{}}]}}
  let options = @traceveil.RedactionOptions::new(body_policy=@traceveil.Keep)
  let output = @traceveil.sanitize_har(source, options~).sanitized_har()
  assert_false(output.contains("body-password-secret"))
  assert_true(output.contains("[REDACTED:body-secret:"))
  assert_true(output.contains("alice@example.com"))
  assert_true(output.contains("req-123"))
}

///|
test "ipv4 detection ignores invalid octets and version chains" {
  assert_eq(@traceveil.sanitize_text("999.1.1.1"), "999.1.1.1")
  assert_eq(@traceveil.sanitize_text("1.1.1.1.5"), "1.1.1.1.5")
  assert_true(
    @traceveil.sanitize_text("valid 203.0.113.42").contains(
      "[REDACTED:ip-address:",
    ),
  )
}

///|
test "redaction is idempotent and verification detects residual secrets" {
  let source =
    #|{"log":{"entries":[{"pageref":"page_1","request":{"url":"https://api.example.com/?token=verify-query-secret","headers":[{"name":"Authorization","value":"Bearer verify-header-secret"}],"queryString":[{"name":"token","value":"verify-query-secret"}],"cookies":[{"name":"sid","value":"verify-cookie-secret"}],"postData":{"mimeType":"application/json","text":"{\"password\":\"verify-body-secret\",\"email\":\"verify@example.com\"}"},"headersSize":0,"bodySize":0},"response":{"status":200,"headers":[],"cookies":[],"content":{"mimeType":"text/plain","text":""},"headersSize":0,"bodySize":0},"timings":{},"serverIPAddress":"198.51.100.12"}]}}
  let first = @traceveil.sanitize_har(source, source_name="raw.har")
  let first_har = first.sanitized_har()
  let second = @traceveil.sanitize_har(first_har, source_name="safe.har")
  assert_true(second.is_clean())
  assert_eq(second.sanitized_har(), first_har)

  let clean = @traceveil.verify_har(first_har, source_name="safe.har")
  assert_true(clean.is_clean())
  assert_true(clean.verification_report().contains("**PASS**"))
  assert_false(clean.verification_report().contains("verify-query-secret"))

  let dirty = @traceveil.verify_har(source, source_name="raw.har")
  assert_false(dirty.is_clean())
  assert_true(dirty.verification_report().contains("**FAIL**"))
  assert_true(dirty.redaction_count() >= 5)
  assert_false(dirty.verification_report().contains("verify-query-secret"))
  assert_false(dirty.verification_report().contains("verify-header-secret"))
  assert_false(dirty.verification_report().contains("verify-body-secret"))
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

///|
test "json audit output is structured and secret-free" {
  let source =
    #|{"log":{"entries":[{"request":{"url":"https://api.example.com/?token=query-secret-json","headers":[{"name":"Authorization","value":"Bearer header-secret-json"}],"queryString":[],"cookies":[],"headersSize":0,"bodySize":0},"response":{"status":200,"headers":[],"cookies":[],"content":{"mimeType":"application/json","text":"{\"email\":\"alice@example.com\"}"},"headersSize":0,"bodySize":0},"timings":{}}]}}
  let result = @traceveil.sanitize_har(source, source_name="ci.har")
  let json = result.audit_json()
  let parsed = @json.parse(json)
  assert_true(parsed is Json::Object(_))
  assert_true(json.contains("\"schema_version\": 1"))
  assert_true(json.contains("\"clean\": false"))
  assert_true(json.contains("\"source\": \"ci.har\""))
  assert_true(json.contains("\"findings\": 3"))
  assert_true(json.contains("\"category\": \"authorization\""))
  assert_true(json.contains("\"category\": \"email\""))
  assert_false(json.contains("query-secret-json"))
  assert_false(json.contains("header-secret-json"))
  assert_false(json.contains("alice@example.com"))
}

///|
test "audit severity thresholds count findings at or above a level" {
  let source =
    #|{"log":{"entries":[{"request":{"url":"https://api.example.com/?token=threshold-secret","headers":[],"queryString":[],"cookies":[],"headersSize":0,"bodySize":0},"response":{"status":200,"headers":[],"cookies":[],"content":{"mimeType":"application/json","text":"{\"email\":\"threshold@example.com\"}"},"headersSize":0,"bodySize":0},"timings":{},"serverIPAddress":"198.51.100.77"}]}}
  let result = @traceveil.sanitize_har(source)
  assert_eq(result.at_or_above_count(@traceveil.High), 1)
  assert_eq(result.at_or_above_count(@traceveil.Medium), 2)
  assert_eq(result.at_or_above_count(@traceveil.Low), 3)
}

///|
test "audit baseline suppresses exact findings and detects changed values" {
  let source =
    #|{"log":{"entries":[{"request":{"url":"https://api.example.com/?token=baseline-secret-one","headers":[],"queryString":[],"cookies":[],"headersSize":0,"bodySize":0},"response":{"status":200,"headers":[],"cookies":[],"content":{"mimeType":"text/plain","text":""},"headersSize":0,"bodySize":0},"timings":{}}]}}
  let changed =
    #|{"log":{"entries":[{"request":{"url":"https://api.example.com/?token=baseline-secret-two","headers":[],"queryString":[],"cookies":[],"headersSize":0,"bodySize":0},"response":{"status":200,"headers":[],"cookies":[],"content":{"mimeType":"text/plain","text":""},"headersSize":0,"bodySize":0},"timings":{}}]}}
  let first = @traceveil.sanitize_har(source)
  let baseline = @traceveil.AuditBaseline::from_result(first)
  assert_eq(baseline.count(), 1)
  let parsed = @traceveil.parse_audit_baseline(baseline.json())
  assert_eq(parsed.count(), 1)
  assert_eq(parsed.suppressed_count(first), 1)
  assert_eq(parsed.new_finding_count(first), 0)
  assert_eq(parsed.new_at_or_above_count(first, @traceveil.High), 0)

  let second = @traceveil.sanitize_har(changed)
  assert_eq(parsed.suppressed_count(second), 0)
  assert_eq(parsed.new_finding_count(second), 1)
  assert_true(
    first.audit_json_with_baseline(parsed).contains("\"new_findings\": 0"),
  )
  assert_true(
    first
    .sarif_json_with_baseline(parsed)
    .contains("\"baselineState\": \"unchanged\""),
  )
  assert_true(
    second.audit_json_with_baseline(parsed).contains("\"new_findings\": 1"),
  )
  assert_false(baseline.json().contains("baseline-secret-one"))
}

///|
test "sarif audit output is standard secret-free and reviewable" {
  let source =
    #|{"log":{"entries":[{"request":{"url":"https://api.example.com/?token=sarif-query-secret","headers":[{"name":"Authorization","value":"Bearer sarif-header-secret"}],"queryString":[],"cookies":[],"headersSize":0,"bodySize":0},"response":{"status":200,"headers":[],"cookies":[],"content":{"mimeType":"application/json","text":"{\"email\":\"sarif@example.com\"}"},"headersSize":0,"bodySize":0},"timings":{},"serverIPAddress":"198.51.100.42"}]}}
  let result = @traceveil.sanitize_har(
    source,
    source_name="reports\\ci trace.har",
  )
  let sarif = result.sarif_json()
  let parsed = @json.parse(sarif)
  assert_true(parsed is Json::Object(_))
  assert_true(
    sarif.contains(
      "\"$schema\": \"https://json.schemastore.org/sarif-2.1.0.json\"",
    ),
  )
  assert_true(sarif.contains("\"version\": \"2.1.0\""))
  assert_true(sarif.contains("\"name\": \"TraceVeil\""))
  assert_true(sarif.contains("\"semanticVersion\": \"0.15.0\""))
  assert_true(sarif.contains("\"ruleId\": \"traceveil/authorization\""))
  assert_true(sarif.contains("\"ruleId\": \"traceveil/query-secret\""))
  assert_true(sarif.contains("\"level\": \"error\""))
  assert_true(sarif.contains("\"level\": \"warning\""))
  assert_true(sarif.contains("\"level\": \"note\""))
  assert_true(sarif.contains("\"uri\": \"ci%20trace.har\""))
  assert_true(sarif.contains("\"traceveil/v1\":"))
  assert_true(sarif.contains("\"harPath\":"))
  assert_false(sarif.contains("sarif-query-secret"))
  assert_false(sarif.contains("sarif-header-secret"))
  assert_false(sarif.contains("sarif@example.com"))
  assert_false(sarif.contains("198.51.100.42"))
}

///|
test "sarif results retain deterministic fingerprints and rule metadata" {
  let source =
    #|{"log":{"entries":[{"request":{"url":"https://api.example.com/?token=sarif-stable-secret","headers":[],"queryString":[],"cookies":[],"headersSize":0,"bodySize":0},"response":{"status":200,"headers":[],"cookies":[],"content":{"mimeType":"text/plain","text":""},"headersSize":0,"bodySize":0},"timings":{}}]}}
  let result = @traceveil.sanitize_har(source, source_name="stable.har")
  let first = result.sarif_json()
  let second = result.sarif_json()
  assert_eq(first, second)
  let root = match @json.parse(first) {
    Json::Object(root) => root
    _ => abort("Expected a SARIF object")
  }
  let runs = match root.get("runs") {
    Some(Json::Array(runs)) => runs
    _ => abort("Expected SARIF runs")
  }
  assert_eq(runs.length(), 1)
  let run = match runs[0] {
    Json::Object(run) => run
    _ => abort("Expected a SARIF run")
  }
  let results = match run.get("results") {
    Some(Json::Array(results)) => results
    _ => abort("Expected SARIF results")
  }
  assert_eq(results.length(), result.redaction_count())
  let tool = match run.get("tool") {
    Some(Json::Object(tool)) => tool
    _ => abort("Expected a SARIF tool")
  }
  let driver = match tool.get("driver") {
    Some(Json::Object(driver)) => driver
    _ => abort("Expected a SARIF driver")
  }
  let rules = match driver.get("rules") {
    Some(Json::Array(rules)) => rules
    _ => abort("Expected SARIF rules")
  }
  assert_eq(rules.length(), 10)
}

///|
test "clean SARIF verification output has no findings" {
  let source =
    #|{"log":{"entries":[{"request":{"url":"https://api.example.com/?token=clean-sarif-secret","headers":[],"queryString":[],"cookies":[],"headersSize":0,"bodySize":0},"response":{"status":200,"headers":[],"cookies":[],"content":{"mimeType":"text/plain","text":""},"headersSize":0,"bodySize":0},"timings":{}}]}}
  let sanitized = @traceveil.sanitize_har(source).sanitized_har()
  let verification = @traceveil.verify_har(sanitized, source_name="clean.har")
  assert_true(verification.is_clean())
  let sarif = verification.sarif_json()
  assert_true(sarif.contains("\"results\": []"))
  assert_true(sarif.contains("\"clean\": true"))
  assert_false(sarif.contains("clean-sarif-secret"))
}

///|
test "html audit output is escaped, bounded, and secret-free" {
  let source =
    #|{"log":{"entries":[{"request":{"url":"https://api.example.com/?token=query-secret-html","headers":[{"name":"Authorization","value":"Bearer header-secret-html"}],"queryString":[],"cookies":[],"headersSize":0,"bodySize":0},"response":{"status":200,"headers":[],"cookies":[],"content":{"mimeType":"application/json","text":"{\"email\":\"alice@example.com\"}"},"headersSize":0,"bodySize":0},"timings":{}}]}}
  let result = @traceveil.sanitize_har(
    source,
    source_name="<script>alert(1)</script>.har",
  )
  let html = result.audit_html(max_findings=1)
  assert_true(html.has_prefix("<!doctype html>"))
  assert_true(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;.har"))
  assert_false(html.contains("<script>alert(1)</script>"))
  assert_true(html.contains("Showing 1 of 3 findings"))
  assert_true(html.contains("Additional findings are omitted"))
  assert_false(html.contains("query-secret-html"))
  assert_false(html.contains("header-secret-html"))
  assert_false(html.contains("alice@example.com"))

  let zero = result.audit_html(max_findings=0)
  assert_true(zero.contains("Showing 0 of 3 findings"))
  assert_false(zero.contains("[REDACTED:"))

  let truncated = @traceveil.sanitize_har(source, source_name="A".repeat(500)).audit_html()
  assert_true(truncated.contains("&hellip;"))
  assert_false(truncated.contains("A".repeat(201)))
}

///|
test "page selection minimizes entries and page metadata" {
  let source =
    #|{"log":{"version":"1.2","creator":{"name":"test","version":"1"},"pages":[{"id":"page_a","title":"Page A"},{"id":"page_b","title":"Page B"}],"entries":[{"pageref":"page_a","request":{"url":"https://example.com/a?token=secret-a-1","headers":[],"queryString":[],"cookies":[],"headersSize":0,"bodySize":0},"response":{"status":200,"headers":[],"cookies":[],"content":{"mimeType":"text/plain","text":"A1"},"headersSize":0,"bodySize":2},"timings":{}},{"pageref":"page_a","request":{"url":"https://example.com/a2?token=secret-a-2","headers":[],"queryString":[],"cookies":[],"headersSize":0,"bodySize":0},"response":{"status":201,"headers":[],"cookies":[],"content":{"mimeType":"text/plain","text":"A2"},"headersSize":0,"bodySize":2},"timings":{}},{"pageref":"page_b","request":{"url":"https://example.com/b?token=secret-b","headers":[],"queryString":[],"cookies":[],"headersSize":0,"bodySize":0},"response":{"status":500,"headers":[],"cookies":[],"content":{"mimeType":"text/plain","text":"B"},"headersSize":0,"bodySize":1},"timings":{}}]}}
  let result = @traceveil.sanitize_har(
    source,
    selection=@traceveil.TraceSelection::page("page_a"),
  )
  let output = result.sanitized_har()
  assert_eq(result.entry_count(), 2)
  assert_true(result.selection().description().contains("page_a"))
  assert_true(output.contains("Page A"))
  assert_false(output.contains("Page B"))
  assert_false(output.contains("secret-a-1"))
  assert_false(output.contains("secret-a-2"))
  assert_false(output.contains("secret-b"))
  assert_true(result.audit_json().contains("\"selection\": \"page: page_a\""))
  assert_true(
    result.audit_html().contains("Selection: <code>page: page_a</code>"),
  )
}

///|
test "entry selection removes unrelated entries and validates indexes" {
  let source =
    #|{"log":{"version":"1.2","pages":[{"id":"page_a","title":"Page A"},{"id":"page_b","title":"Page B"}],"entries":[{"pageref":"page_a","request":{"url":"https://example.com/a?token=secret-a","headers":[],"queryString":[],"cookies":[],"headersSize":0,"bodySize":0},"response":{"status":200,"headers":[],"cookies":[],"content":{"mimeType":"text/plain","text":"A"},"headersSize":0,"bodySize":1},"timings":{}},{"pageref":"page_b","request":{"url":"https://example.com/b?token=secret-b","headers":[],"queryString":[],"cookies":[],"headersSize":0,"bodySize":0},"response":{"status":500,"headers":[],"cookies":[],"content":{"mimeType":"text/plain","text":"B"},"headersSize":0,"bodySize":1},"timings":{}}]}}
  let result = @traceveil.sanitize_har(
    source,
    selection=@traceveil.TraceSelection::entry(1),
  )
  let output = result.sanitized_har()
  assert_eq(result.entry_count(), 1)
  assert_false(output.contains("Page A"))
  assert_true(output.contains("Page B"))
  assert_false(output.contains("secret-a"))
  assert_false(output.contains("secret-b"))
  assert_true(result.report().contains("Selection: `entry: 1`"))

  let mut entry_failed = false
  ignore(
    @traceveil.sanitize_har(
      source,
      selection=@traceveil.TraceSelection::entry(9),
    ),
  ) catch {
    _ => entry_failed = true
  }
  assert_true(entry_failed)

  let mut page_failed = false
  ignore(
    @traceveil.sanitize_har(
      source,
      selection=@traceveil.TraceSelection::page("missing"),
    ),
  ) catch {
    _ => page_failed = true
  }
  assert_true(page_failed)
}

///|
test "har comparison reports endpoint status and duration changes" {
  let baseline =
    #|{"log":{"entries":[{"request":{"method":"GET","url":"https://api.example.com/a?token=baseline-secret","headers":[]},"response":{"status":200},"time":100},{"request":{"method":"POST","url":"https://api.example.com/b?token=baseline-secret","headers":[]},"response":{"status":200},"time":50},{"request":{"method":"DELETE","url":"https://api.example.com/gone?token=baseline-secret","headers":[]},"response":{"status":404},"time":10}]}}
  let candidate =
    #|{"log":{"entries":[{"request":{"method":"GET","url":"https://api.example.com/a?token=candidate-secret","headers":[]},"response":{"status":500},"time":200},{"request":{"method":"POST","url":"https://api.example.com/b?token=candidate-secret","headers":[]},"response":{"status":200},"time":52},{"request":{"method":"GET","url":"https://api.example.com/new?token=candidate-secret","headers":[]},"response":{"status":201},"time":20}]}}
  let comparison = @traceveil.compare_har(
    baseline,
    candidate,
    baseline_name="baseline.har",
    candidate_name="candidate.har",
  )
  assert_eq(comparison.baseline_entries(), 3)
  assert_eq(comparison.candidate_entries(), 3)
  assert_eq(comparison.change_count(), 4)
  assert_eq(comparison.added_count(), 1)
  assert_eq(comparison.removed_count(), 1)
  assert_eq(comparison.status_change_count(), 1)
  assert_eq(comparison.duration_change_count(), 1)
  assert_false(comparison.is_identical())

  let report = comparison.report()
  assert_true(report.contains("**changed**"))
  assert_true(report.contains("GET"))
  assert_true(report.contains("/a"))
  assert_true(report.contains("status-changed"))
  assert_true(report.contains("duration-changed"))
  assert_false(report.contains("baseline-secret"))
  assert_false(report.contains("candidate-secret"))

  let json = comparison.json()
  let parsed = @json.parse(json)
  assert_true(parsed is Json::Object(_))
  assert_true(json.contains("\"status_changed\": 1"))
  assert_true(json.contains("\"duration_changed\": 1"))
  assert_false(json.contains("baseline-secret"))
  assert_false(json.contains("candidate-secret"))
}

///|
test "identical har comparison reports no changes" {
  let source =
    #|{"log":{"entries":[{"request":{"method":"GET","url":"https://api.example.com/a?token=secret","headers":[]},"response":{"status":200},"time":100}]}}
  let comparison = @traceveil.compare_har(source, source)
  assert_true(comparison.is_identical())
  assert_eq(comparison.change_count(), 0)
  assert_true(comparison.report().contains("**identical**"))
  assert_false(comparison.report().contains("secret"))
}

///|
test "html comparison is escaped and bounded" {
  let baseline =
    #|{"log":{"entries":[{"request":{"method":"GET","url":"https://api.example.com/<script>alert(1)</script>?token=html-baseline-secret","headers":[]},"response":{"status":200},"time":10}]}}
  let candidate =
    #|{"log":{"entries":[{"request":{"method":"GET","url":"https://api.example.com/<script>alert(1)</script>?token=html-candidate-secret","headers":[]},"response":{"status":500},"time":10}]}}
  let comparison = @traceveil.compare_har(baseline, candidate)
  let html = comparison.html(max_changes=1)
  assert_true(html.has_prefix("<!doctype html>"))
  assert_true(html.contains("Content-Security-Policy"))
  assert_true(html.contains("Showing 1 of 1 changes"))
  assert_true(html.contains("status-changed"))
  assert_true(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"))
  assert_false(html.contains("<script>alert(1)</script>"))
  assert_false(html.contains("html-baseline-secret"))
  assert_false(html.contains("html-candidate-secret"))

  let zero = comparison.html(max_changes=0)
  assert_true(zero.contains("Showing 0 of 1 changes"))
  assert_false(zero.contains("<tr><td class=\"kind\">"))
}

///|
test "redaction receipt contains deterministic digests and policy" {
  let source =
    #|{"log":{"entries":[{"request":{"url":"https://api.example.com/?token=receipt-secret","headers":[],"queryString":[],"cookies":[],"headersSize":0,"bodySize":0},"response":{"status":200,"headers":[],"cookies":[],"content":{"mimeType":"text/plain","text":""},"headersSize":0,"bodySize":0},"timings":{}}]}}
  let options = @traceveil.RedactionOptions::new(body_policy=@traceveil.Drop)
  let result = @traceveil.sanitize_har(
    source,
    source_name="receipt-input.har",
    options~,
  )
  assert_eq(result.source_sha256().length(), 64)
  let receipt = result.receipt_json(
    output_name="receipt-output.har",
    verified=true,
  )
  let parsed = @json.parse(receipt)
  assert_true(parsed is Json::Object(_))
  assert_true(receipt.contains("\"schema_version\": 1"))
  assert_true(receipt.contains("\"name\": \"receipt-input.har\""))
  assert_true(receipt.contains("\"name\": \"receipt-output.har\""))
  assert_true(receipt.contains("\"body_policy\": \"drop\""))
  assert_true(receipt.contains("\"verified\": true"))
  assert_true(
    receipt.contains("\"sha256\": \"" + result.source_sha256() + "\""),
  )
  assert_false(receipt.contains("receipt-secret"))
}

///|
test "rule config parses custom fields and defaults" {
  let source =
    #|{"version":1,"sensitive_headers":["X-Company-Key"],"sensitive_query_keys":["customer_token"],"sensitive_body_keys":["account_number"],"allowed_keys":["trace_id"],"body_policy":"drop","redact_emails":false,"redact_ip_addresses":false}
  let config = @traceveil.parse_rule_config(source)
  assert_eq(config.sensitive_header_count(), 1)
  assert_eq(config.sensitive_query_key_count(), 1)
  assert_eq(config.sensitive_body_key_count(), 1)
  assert_eq(config.allowed_key_count(), 1)
  assert_true(config.body_policy() == Some(@traceveil.Drop))
  assert_true(config.redact_emails() == Some(false))
  assert_true(config.redact_ip_addresses() == Some(false))
}

///|
test "rule config rejects unsupported versions and field types" {
  let mut version_failed = false
  ignore(@traceveil.parse_rule_config("{\"version\":2}")) catch {
    _ => version_failed = true
  }
  assert_true(version_failed)

  let mut type_failed = false
  ignore(
    @traceveil.parse_rule_config(
      "{\"version\":1,\"sensitive_headers\":\"X-Company-Key\"}",
    ),
  ) catch {
    _ => type_failed = true
  }
  assert_true(type_failed)

  let mut empty_rule_failed = false
  ignore(
    @traceveil.parse_rule_config(
      "{\"version\":1,\"sensitive_headers\":[\"  \"]}",
    ),
  ) catch {
    _ => empty_rule_failed = true
  }
  assert_true(empty_rule_failed)
}

///|
test "custom rules and allowlist apply to HAR fields" {
  let source =
    #|{"log":{"entries":[{"request":{"url":"https://api.example.com/item?token=public-token&customer_token=custom-query&trace_id=trace-123","headers":[{"name":"X-Company-Key","value":"custom-header-secret"}],"queryString":[{"name":"token","value":"public-token"},{"name":"customer_token","value":"custom-query"},{"name":"trace_id","value":"trace-123"}],"cookies":[],"postData":{"mimeType":"application/json","text":"{\"account_number\":\"account-secret\",\"trace_id\":\"trace-body\",\"password\":\"builtin-secret\",\"email\":\"alice@example.com\",\"ip\":\"203.0.113.42\"}"},"headersSize":0,"bodySize":0},"response":{"status":200,"headers":[],"cookies":[],"content":{"mimeType":"text/plain","text":""},"headersSize":0,"bodySize":0},"timings":{}}]}}
  let config = @traceveil.parse_rule_config(
    (
      #|{"version":1,"sensitive_headers":["X-Company-Key"],"sensitive_query_keys":["customer_token"],"sensitive_body_keys":["account_number"],"allowed_keys":["token","trace_id"],"redact_emails":false,"redact_ip_addresses":false}
    ),
  )
  let options = @traceveil.RedactionOptions::from_rules(config)
  let result = @traceveil.sanitize_har(source, options~)
  let output = result.sanitized_har()
  assert_true(output.contains("[REDACTED:custom-rule:"))
  assert_false(output.contains("custom-header-secret"))
  assert_false(output.contains("custom-query"))
  assert_false(output.contains("account-secret"))
  assert_false(output.contains("builtin-secret"))
  assert_true(output.contains("public-token"))
  assert_true(output.contains("trace-123"))
  assert_true(output.contains("trace-body"))
  assert_true(output.contains("alice@example.com"))
  assert_true(output.contains("203.0.113.42"))
}

///|
test "rule config body policy applies unless CLI overrides it" {
  let source =
    #|{"log":{"entries":[{"request":{"url":"https://example.com/","headers":[],"queryString":[],"cookies":[],"postData":{"mimeType":"text/plain","text":"body should disappear"},"headersSize":0,"bodySize":0},"response":{"status":200,"headers":[],"cookies":[],"content":{"mimeType":"text/plain","text":""},"headersSize":0,"bodySize":0},"timings":{}}]}}
  let config = @traceveil.parse_rule_config(
    "{\"version\":1,\"body_policy\":\"drop\"}",
  )
  let configured = @traceveil.sanitize_har(
    source,
    options=@traceveil.RedactionOptions::from_rules(config),
  )
  assert_false(configured.sanitized_har().contains("body should disappear"))

  let overridden = @traceveil.sanitize_har(
    source,
    options=@traceveil.RedactionOptions::from_rules(config).with_body_policy(
      @traceveil.Keep,
    ),
  )
  assert_true(overridden.sanitized_har().contains("body should disappear"))
}
