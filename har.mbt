///|
priv struct ScanState {
  findings : Array[Finding]
  entry_count : Int32
}

///|
fn add_finding(
  state : ScanState,
  path : String,
  kind : FindingKind,
  replacement : String,
) -> Unit {
  state.findings.push({
    index: state.findings.length() + 1,
    path,
    kind,
    severity: severity_for(kind),
    replacement,
  })
}

///|
fn object_get_string(object : Map[String, Json], key : String) -> String? {
  match object.get(key) {
    Some(Json::String(value)) => Some(value)
    _ => None
  }
}

///|
fn entry_page_ref(entry : Json) -> String? {
  match entry {
    Json::Object(object) => object_get_string(object, "pageref")
    _ => None
  }
}

///|
fn page_id(page : Json) -> String? {
  match page {
    Json::Object(object) => object_get_string(object, "id")
    _ => None
  }
}

///|
fn select_entries(
  entries : Array[Json],
  selection : TraceSelection,
) -> (Array[Json], Array[String]) raise {
  match selection {
    All => (entries, [])
    Entry(index) => {
      if index < 0 || index >= entries.length() {
        fail(
          "TraceVeil entry index \{index} is out of range for \{entries.length()} entries",
        )
      }
      let selected = [entries[index]]
      let page_refs = match entry_page_ref(entries[index]) {
        Some(id) => [id]
        None => []
      }
      (selected, page_refs)
    }
    Page(id) => {
      let selected = Array()
      for entry in entries {
        match entry_page_ref(entry) {
          Some(page_ref) if page_ref == id => selected.push(entry)
          _ => ()
        }
      }
      if selected.is_empty() {
        fail("TraceVeil found no HAR entries for page '\{id}'")
      }
      (selected, [id])
    }
  }
}

///|
fn filtered_pages(
  pages : Array[Json],
  page_refs : Array[String],
) -> Array[Json] {
  let result = Array()
  for page in pages {
    match page_id(page) {
      Some(id) => if page_refs.contains(id) { result.push(page) }
      None => ()
    }
  }
  result
}

///|
fn append_path(path : String, segment : String) -> String {
  if path == "" {
    segment
  } else {
    path + "." + segment
  }
}

///|
fn append_index(path : String, index : Int32) -> String {
  path + "[" + index.to_string() + "]"
}

///|
fn redact_sensitive_value(
  value : Json,
  path : String,
  kind : FindingKind,
  state : ScanState,
  options : RedactionOptions,
) -> Json {
  if value is Json::String(text) && is_redaction_marker(text) {
    return value
  }
  let original = match value {
    Json::String(value) => value
    _ => value.stringify()
  }
  let replacement = marker(kind, original, options)
  add_finding(state, path, kind, replacement)
  Json::string(replacement)
}

///|
fn redact_header_array(
  headers : Array[Json],
  path : String,
  state : ScanState,
  options : RedactionOptions,
) -> Json {
  let result = Array()
  for index, header in headers {
    match header {
      Json::Object(object) => {
        let name = object_get_string(object, "name").unwrap_or("")
        match classify_header(name, options) {
          Some(kind) => {
            let updated = object.copy()
            let value = object.get("value").unwrap_or(Json::string(""))
            updated.set(
              "value",
              redact_sensitive_value(
                value,
                append_path(append_index(path, index), "value"),
                kind,
                state,
                options,
              ),
            )
            result.push(Json::object(updated))
          }
          None => result.push(header)
        }
      }
      _ => result.push(header)
    }
  }
  Json::array(result)
}

///|
fn redact_name_value_array(
  items : Array[Json],
  path : String,
  state : ScanState,
  options : RedactionOptions,
  cookie_array~ : Bool = false,
) -> Json {
  let result = Array()
  for index, item in items {
    match item {
      Json::Object(object) => {
        let updated = object.copy()
        if cookie_array {
          if updated.contains("value") {
            updated.set(
              "value",
              redact_sensitive_value(
                updated.get("value").unwrap(),
                append_path(append_index(path, index), "value"),
                Cookie,
                state,
                options,
              ),
            )
          }
        } else {
          let name = object_get_string(object, "name").unwrap_or("")
          match classify_query_key(name, options) {
            Some(kind) =>
              if updated.contains("value") {
                updated.set(
                  "value",
                  redact_sensitive_value(
                    updated.get("value").unwrap(),
                    append_path(append_index(path, index), "value"),
                    kind,
                    state,
                    options,
                  ),
                )
              }
            None => ()
          }
        }
        result.push(Json::object(updated))
      }
      _ => result.push(item)
    }
  }
  Json::array(result)
}

///|
fn redact_body_text(
  text : String,
  path : String,
  state : ScanState,
  options : RedactionOptions,
) -> String {
  match options.body_policy {
    Drop => {
      let replacement = "[REDACTED:body]"
      if text != replacement {
        add_finding(state, path, BodySecret, replacement)
      }
      replacement
    }
    Keep => {
      let parsed = Some(@json.parse(text)) catch { _ => None }
      match parsed {
        Some(json) =>
          redact_value(json, path, state, options).stringify(indent=2)
        None => text
      }
    }
    Redact => {
      let parsed = Some(@json.parse(text)) catch { _ => None }
      match parsed {
        Some(json) => {
          let redacted = redact_value(json, path, state, options)
          redacted.stringify(indent=2)
        }
        None => {
          let redacted = redact_text(text, options)
          if redacted != text {
            let kind = classify_text_redaction(text, options).unwrap_or(
              BodySecret,
            )
            add_finding(state, path, kind, "[REDACTED:body-content]")
          }
          redacted
        }
      }
    }
  }
}

///|
fn redact_object(
  object : Map[String, Json],
  path : String,
  state : ScanState,
  options : RedactionOptions,
) -> Json {
  let result = Map([])
  for key, value in object {
    let child_path = append_path(path, key)
    match key {
      "headers" =>
        match value {
          Json::Array(items) =>
            result.set(
              key,
              redact_header_array(items, child_path, state, options),
            )
          _ => result.set(key, value)
        }
      "cookies" =>
        match value {
          Json::Array(items) =>
            result.set(
              key,
              redact_name_value_array(
                items,
                child_path,
                state,
                options,
                cookie_array=true,
              ),
            )
          _ => result.set(key, value)
        }
      "queryString" =>
        match value {
          Json::Array(items) =>
            result.set(
              key,
              redact_name_value_array(items, child_path, state, options),
            )
          _ => result.set(key, value)
        }
      "url" =>
        match value {
          Json::String(url) => {
            let redacted = redact_url(url, options)
            if redacted != url {
              let has_url_credential = match url.find("://") {
                Some(scheme_end) => {
                  let start = scheme_end + 3
                  match last_at(url, start, url.length()) {
                    Some(at) =>
                      at > start && at < authority_end(url, start, url.length())
                    None => false
                  }
                }
                None => false
              }
              add_finding(
                state,
                child_path,
                if has_url_credential {
                  UrlCredential
                } else if url_has_custom_rule(url, options) {
                  CustomRule
                } else {
                  QuerySecret
                },
                redacted,
              )
            }
            result.set(key, Json::string(redacted))
          }
          _ => result.set(key, value)
        }
      "serverIPAddress" if options.redact_server_ip =>
        result.set(
          key,
          redact_sensitive_value(
            value,
            child_path,
            ServerIdentifier,
            state,
            options,
          ),
        )
      "text" if path.contains(".content") || path.contains(".postData") =>
        match value {
          Json::String(text) => {
            let redacted = redact_body_text(text, child_path, state, options)
            result.set(key, Json::string(redacted))
          }
          _ => result.set(key, value)
        }
      _ =>
        match classify_body_key(key, options) {
          Some(kind) =>
            result.set(
              key,
              redact_sensitive_value(value, child_path, kind, state, options),
            )
          None =>
            result.set(key, redact_value(value, child_path, state, options))
        }
    }
  }
  Json::object(result)
}

///|
fn redact_value(
  value : Json,
  path : String,
  state : ScanState,
  options : RedactionOptions,
) -> Json {
  match value {
    Json::Object(object) => redact_object(object, path, state, options)
    Json::Array(items) => {
      let result = Array()
      for index, item in items {
        result.push(
          redact_value(item, append_index(path, index), state, options),
        )
      }
      Json::array(result)
    }
    Json::String(text) => {
      let redacted = redact_text(text, options)
      match options.body_policy {
        Keep => Json::string(text)
        _ => {
          if redacted != text {
            let kind = classify_text_redaction(text, options).unwrap_or(
              BodySecret,
            )
            add_finding(state, path, kind, redacted)
          }
          Json::string(redacted)
        }
      }
    }
    _ => value
  }
}

///|
fn sanitize_markdown(value : String) -> String {
  let out = StringBuilder()
  for char in value {
    match char {
      '|' => out.write_string("\\|")
      '\r' | '\n' => out.write_char(' ')
      _ => out.write_char(char)
    }
  }
  out.to_string()
}

///|
fn render_report(
  findings : Array[Finding],
  entry_count : Int32,
  source_name : String,
  selection : TraceSelection,
  marker_mode : MarkerMode,
  fingerprint_length : Int32,
) -> String {
  let high = findings
    .iter()
    .filter(fn(finding) { finding.severity == High })
    .count()
  let medium = findings
    .iter()
    .filter(fn(finding) { finding.severity == Medium })
    .count()
  let low = findings
    .iter()
    .filter(fn(finding) { finding.severity == Low })
    .count()
  let out = StringBuilder()
  out.write_string("# TraceVeil privacy report\n\n")
  out.write_string("- Source: `\{sanitize_markdown(source_name)}`\n")
  out.write_string(
    "- Selection: `\{sanitize_markdown(selection.description())}`\n",
  )
  out.write_string("- HAR entries: \{entry_count}\n")
  out.write_string("- Findings: \{findings.length()}\n")
  out.write_string(
    "- Fingerprint: \{marker_mode} (\{fingerprint_length} hex characters)\n",
  )
  out.write_string("- Severity: \{high} high, \{medium} medium, \{low} low\n")
  out.write_string(
    if findings.is_empty() {
      "- Result: **clean**\n\n"
    } else {
      "- Result: **redaction performed**\n\n"
    },
  )
  if findings.is_empty() {
    out.write_string(
      "No matching credentials or personal identifiers were found by the built-in rules.\n",
    )
  } else {
    out.write_string("| # | Severity | Category | HAR path | Replacement |\n")
    out.write_string("|---|---|---|---|---|\n")
    for finding in findings {
      out.write_string(
        "| \{finding.index} | \{finding.severity} | \{finding.kind} | `\{sanitize_markdown(finding.path)}` | `\{sanitize_markdown(finding.replacement)}` |\n",
      )
    }
    out.write_string(
      "\n> TraceVeil is a deterministic best-effort sanitizer. Review the output before publishing it; it cannot prove that every secret has been removed.\n",
    )
  }
  out.to_string()
}

///|
/// Parse and sanitize a HAR document.
///
/// The returned document remains HAR-shaped. Header and cookie names are
/// retained so the network trace stays diagnostically useful.
pub fn sanitize_har(
  source : String,
  source_name~ : String = "trace.har",
  options~ : RedactionOptions = default_options(),
  selection~ : TraceSelection = All,
) -> RedactionResult raise {
  let parsed = @json.parse(source)
  let root = match parsed {
    Json::Object(root) => root
    _ => fail("TraceVeil expected a HAR JSON object")
  }
  let log = match root.get("log") {
    Some(Json::Object(log)) => log
    _ => fail("TraceVeil expected a HAR document with a log object")
  }
  let entries = match log.get("entries") {
    Some(Json::Array(entries)) => entries
    _ => fail("TraceVeil expected log.entries to be an array")
  }
  let (selected_entries, page_refs) = select_entries(entries, selection)
  let selected_log = log.copy()
  selected_log.set("entries", Json::array(selected_entries))
  match selection {
    All => ()
    Page(_) | Entry(_) =>
      match log.get("pages") {
        Some(Json::Array(pages)) =>
          selected_log.set(
            "pages",
            Json::array(filtered_pages(pages, page_refs)),
          )
        _ => ()
      }
  }
  let state = { findings: Array(), entry_count: selected_entries.length(), }
  let sanitized_log = redact_object(selected_log, "log", state, options)
  let sanitized_root = root.copy()
  sanitized_root.set("log", sanitized_log)
  let sanitized_json = Json::object(sanitized_root)
  let custom_rule_count = options.rules.sensitive_headers.length() +
    options.rules.sensitive_query_keys.length() +
    options.rules.sensitive_body_keys.length() +
    options.rules.allowed_keys.length()
  let (marker_mode, fingerprint_length) = match options.marker_key {
    Some(_) => (Hmac, 16)
    None => (Standard, 8)
  }
  {
    sanitized_json,
    sanitized_har: sanitized_json.stringify(indent=2),
    report: render_report(
      state.findings,
      state.entry_count,
      source_name,
      selection,
      marker_mode,
      fingerprint_length,
    ),
    findings: state.findings,
    entry_count: state.entry_count,
    redaction_count: state.findings.length(),
    source_name,
    selection,
    source_sha256: sha256_hex(source),
    body_policy: options.body_policy,
    redact_emails: options.redact_emails,
    redact_ip_addresses: options.redact_ip_addresses,
    redact_server_ip: options.redact_server_ip,
    marker_mode,
    fingerprint_length,
    custom_rule_count,
  }
}

///|
/// Re-scan a HAR document and report any sensitive values that remain.
///
/// Existing TraceVeil markers are treated as already redacted, making this
/// safe to use on a sanitized output.
pub fn verify_har(
  source : String,
  source_name~ : String = "trace.har",
  options~ : RedactionOptions = default_options(),
  selection~ : TraceSelection = All,
) -> RedactionResult raise {
  sanitize_har(source, source_name~, options~, selection~)
}
