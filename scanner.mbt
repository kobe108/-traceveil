///|
fn ascii_lower(value : String) -> String {
  let out = StringBuilder()
  for char in value {
    if char >= 'A' && char <= 'Z' {
      out.write_char((char.to_int() + 32).unsafe_to_char())
    } else {
      out.write_char(char)
    }
  }
  out.to_string()
}

///|
fn normalize_key(value : String) -> String {
  let lower = ascii_lower(value)
  let out = StringBuilder()
  for char in lower {
    if (char >= 'a' && char <= 'z') || (char >= '0' && char <= '9') {
      out.write_char(char)
    }
  }
  out.to_string()
}

///|
fn contains_normalized_key(keys : Array[String], key : String) -> Bool {
  let normalized = normalize_key(key)
  keys.iter().any(fn(candidate) { normalize_key(candidate) == normalized })
}

///|
fn is_allowed_key(key : String, options : RedactionOptions) -> Bool {
  contains_normalized_key(options.rules.allowed_keys, key)
}

///|
fn is_custom_header(key : String, options : RedactionOptions) -> Bool {
  contains_normalized_key(options.rules.sensitive_headers, key)
}

///|
fn is_custom_query_key(key : String, options : RedactionOptions) -> Bool {
  contains_normalized_key(options.rules.sensitive_query_keys, key)
}

///|
fn is_custom_body_key(key : String, options : RedactionOptions) -> Bool {
  contains_normalized_key(options.rules.sensitive_body_keys, key)
}

///|
fn is_authorization_key(key : String) -> Bool {
  let key = normalize_key(key)
  key == "authorization" ||
  key == "proxyauthorization" ||
  key == "xauthtoken" ||
  key == "xxsrftoken" ||
  key == "xcsrftoken"
}

///|
fn is_session_key(key : String) -> Bool {
  let key = normalize_key(key)
  key == "cookie" ||
  key == "setcookie" ||
  key == "session" ||
  key == "sessionid" ||
  key == "xsessionid" ||
  key == "phpsessid" ||
  key == "jsessionid"
}

///|
fn is_api_key(key : String) -> Bool {
  let key = normalize_key(key)
  key == "apikey" ||
  key == "xapikey" ||
  key == "xgoogapikey" ||
  key == "ocpapimsubscriptionkey" ||
  key == "xapitoken" ||
  key == "stripekey" ||
  key == "clientsecret" ||
  key == "clientkey" ||
  key == "secretkey" ||
  key == "privatekey"
}

///|
fn is_builtin_query_secret(key : String) -> Bool {
  let key = normalize_key(key)
  key == "token" ||
  key == "accesstoken" ||
  key == "refreshtoken" ||
  key == "idtoken" ||
  key == "authtoken" ||
  key == "apikey" ||
  key == "key" ||
  key == "secret" ||
  key == "password" ||
  key == "passwd" ||
  key == "auth" ||
  key == "code" ||
  key == "signature" ||
  key == "sig" ||
  key == "jwt"
}

///|
fn classify_query_key(key : String, options : RedactionOptions) -> FindingKind? {
  if is_allowed_key(key, options) {
    None
  } else if is_builtin_query_secret(key) {
    Some(QuerySecret)
  } else if is_custom_query_key(key, options) {
    Some(CustomRule)
  } else {
    None
  }
}

///|
fn is_body_secret_key(key : String, options : RedactionOptions) -> Bool {
  if is_allowed_key(key, options) {
    return false
  }
  if is_builtin_query_secret(key) ||
    is_api_key(key) ||
    is_authorization_key(key) ||
    is_custom_body_key(key, options) {
    return true
  }
  let key = normalize_key(key)
  key == "credential" ||
  key == "credentials" ||
  key == "otp" ||
  key == "pin" ||
  key == "securityanswer"
}

///|
fn classify_body_key(key : String, options : RedactionOptions) -> FindingKind? {
  if is_allowed_key(key, options) {
    None
  } else if is_custom_body_key(key, options) {
    Some(CustomRule)
  } else if is_body_secret_key(key, options) {
    Some(BodySecret)
  } else {
    None
  }
}

///|
fn classify_header(key : String, options : RedactionOptions) -> FindingKind? {
  if is_allowed_key(key, options) {
    None
  } else if is_authorization_key(key) {
    Some(Authorization)
  } else if is_session_key(key) {
    Some(Cookie)
  } else if is_api_key(key) {
    Some(ApiKey)
  } else if is_custom_header(key, options) {
    Some(CustomRule)
  } else {
    None
  }
}

///|
fn marker(
  kind : FindingKind,
  original : String,
  options : RedactionOptions,
) -> String {
  let fingerprint = match options.marker_key {
    Some(key) => {
      let digest = @crypto.hmac(
        @crypto.SHA256::new(),
        @utf8.encode(key),
        @utf8.encode(original),
      )
      @crypto.bytes_to_hex_string(digest)[:16].to_owned()
    }
    None => sha256_hex(original)[:8].to_owned()
  }
  "[REDACTED:\{kind}:\{fingerprint}]"
}

///|
fn severity_for(kind : FindingKind) -> Severity {
  match kind {
    Email | IpAddress => Medium
    ServerIdentifier => Low
    _ => High
  }
}

///|
fn is_local_char(char : Char) -> Bool {
  (char >= 'a' && char <= 'z') ||
  (char >= 'A' && char <= 'Z') ||
  (char >= '0' && char <= '9') ||
  char == '.' ||
  char == '_' ||
  char == '%' ||
  char == '+' ||
  char == '-'
}

///|
fn is_domain_char(char : Char) -> Bool {
  (char >= 'a' && char <= 'z') ||
  (char >= 'A' && char <= 'Z') ||
  (char >= '0' && char <= '9') ||
  char == '-' ||
  char == '.'
}

///|
fn is_digit(char : Char) -> Bool {
  char >= '0' && char <= '9'
}

///|
fn is_redaction_marker(value : String) -> Bool {
  value.has_prefix("[REDACTED:") && value.has_suffix("]")
}

///|
fn char_at(value : String, index : Int32) -> Char {
  value.get_char(index).unwrap()
}

///|
fn redact_bearer_tokens(value : String, options : RedactionOptions) -> String {
  let lower = ascii_lower(value)
  let out = StringBuilder()
  let mut cursor = 0
  while cursor < value.length() {
    match lower[cursor:].to_owned().find("bearer ") {
      Some(relative) => {
        let start = cursor + relative
        out.write_string(value[start:start + 7].to_owned())
        let mut token_start = start + 7
        while token_start < value.length() &&
              (
                char_at(value, token_start) == ' ' ||
                char_at(value, token_start) == '\t'
              ) {
          out.write_char(char_at(value, token_start))
          token_start += 1
        }
        let mut token_end = token_start
        while token_end < value.length() {
          let char = char_at(value, token_end)
          if char == ' ' ||
            char == '\t' ||
            char == '\r' ||
            char == '\n' ||
            char == '"' ||
            char == '\'' ||
            char == ',' ||
            char == ';' {
            break
          }
          token_end += 1
        }
        if token_end > token_start {
          let token = value[token_start:token_end].to_owned()
          if is_redaction_marker(token) {
            out.write_string(token)
          } else {
            out.write_string(marker(Authorization, token, options))
          }
        }
        cursor = token_end
      }
      None => {
        out.write_string(value[cursor:].to_owned())
        cursor = value.length()
      }
    }
  }
  out.to_string()
}

///|
fn redact_emails(value : String, options : RedactionOptions) -> String {
  let out = StringBuilder()
  let mut cursor = 0
  let mut copied = 0
  while cursor < value.length() {
    if char_at(value, cursor) != '@' {
      cursor += 1
      continue
    }
    let mut left = cursor
    while left > copied && is_local_char(char_at(value, left - 1)) {
      left -= 1
    }
    let mut right = cursor + 1
    while right < value.length() && is_domain_char(char_at(value, right)) {
      right += 1
    }
    let domain = value[cursor + 1:right].to_owned()
    let local_part = value[left:cursor].to_owned()
    let domain_has_dot = domain.contains(".")
    let domain_ends_well = right - cursor > 3 &&
      !domain.has_suffix(".") &&
      !domain.has_suffix("-")
    if local_part.length() > 0 && domain_has_dot && domain_ends_well {
      out.write_string(value[copied:left].to_owned())
      let email = value[left:right].to_owned()
      out.write_string(marker(Email, email, options))
      copied = right
      cursor = right
    } else {
      cursor += 1
    }
  }
  if copied < value.length() {
    out.write_string(value[copied:].to_owned())
  }
  out.to_string()
}

///|
fn parse_octet(value : String, start : Int32) -> Int32? {
  let mut cursor = start
  let mut number = 0
  let mut count = 0
  while cursor < value.length() && is_digit(char_at(value, cursor)) && count < 3 {
    number = number * 10 + (char_at(value, cursor).to_int() - '0'.to_int())
    cursor += 1
    count += 1
  }
  if count == 0 || number > 255 {
    None
  } else {
    Some(cursor)
  }
}

///|
fn redact_ipv4(value : String, options : RedactionOptions) -> String {
  let out = StringBuilder()
  let mut cursor = 0
  let mut copied = 0
  while cursor < value.length() {
    let starts_token = cursor == 0 ||
      (
        !is_digit(char_at(value, cursor - 1)) &&
        char_at(value, cursor - 1) != '.'
      )
    if !starts_token || !is_digit(char_at(value, cursor)) {
      cursor += 1
      continue
    }
    match parse_octet(value, cursor) {
      Some(after_first) if after_first < value.length() &&
        char_at(value, after_first) == '.' =>
        match parse_octet(value, after_first + 1) {
          Some(after_second) if after_second < value.length() &&
            char_at(value, after_second) == '.' =>
            match parse_octet(value, after_second + 1) {
              Some(after_third) if after_third < value.length() &&
                char_at(value, after_third) == '.' =>
                match parse_octet(value, after_third + 1) {
                  Some(end) if end == value.length() ||
                    (
                      !is_digit(char_at(value, end)) &&
                      char_at(value, end) != '.'
                    ) => {
                    out.write_string(value[copied:cursor].to_owned())
                    let ip = value[cursor:end].to_owned()
                    out.write_string(marker(IpAddress, ip, options))
                    copied = end
                    cursor = end
                  }
                  _ => cursor += 1
                }
              _ => cursor += 1
            }
          _ => cursor += 1
        }
      _ => cursor += 1
    }
  }
  if copied < value.length() {
    out.write_string(value[copied:].to_owned())
  }
  out.to_string()
}

///|
fn redact_text(value : String, options : RedactionOptions) -> String {
  let mut result = redact_bearer_tokens(value, options)
  if options.redact_emails {
    result = redact_emails(result, options)
  }
  if options.redact_ip_addresses {
    result = redact_ipv4(result, options)
  }
  result
}

///|
fn classify_text_redaction(
  original : String,
  options : RedactionOptions,
) -> FindingKind? {
  if redact_bearer_tokens(original, options) != original {
    Some(Authorization)
  } else if options.redact_emails &&
    redact_emails(original, options) != original {
    Some(Email)
  } else if options.redact_ip_addresses &&
    redact_ipv4(original, options) != original {
    Some(IpAddress)
  } else {
    None
  }
}

///|
fn last_at(value : String, start : Int32, end : Int32) -> Int32? {
  let mut cursor = start
  let mut found = None
  while cursor < end {
    match value[cursor:end].to_owned().find("@") {
      Some(relative) => {
        let position = cursor + relative
        found = Some(position)
        cursor = position + 1
      }
      None => cursor = end
    }
  }
  found
}

///|
fn authority_end(value : String, start : Int32, limit : Int32) -> Int32 {
  let mut cursor = start
  while cursor < limit {
    let char = char_at(value, cursor)
    if char == '/' || char == '?' || char == '#' {
      return cursor
    }
    cursor += 1
  }
  limit
}

///|
fn redact_parameter_list(
  parameters : String,
  options : RedactionOptions,
) -> String {
  let rebuilt = StringBuilder()
  let mut first = true
  for raw_part in parameters.split("&") {
    let part = raw_part.to_owned()
    if !first {
      rebuilt.write_char('&')
    }
    first = false
    match part.find("=") {
      Some(equal) => {
        let key = part[:equal].to_owned()
        let raw_value = part[equal + 1:].to_owned()
        rebuilt.write_string(key)
        rebuilt.write_char('=')
        if is_redaction_marker(raw_value) {
          rebuilt.write_string(raw_value)
        } else {
          match classify_query_key(key, options) {
            Some(kind) => rebuilt.write_string(marker(kind, raw_value, options))
            None => rebuilt.write_string(redact_text(raw_value, options))
          }
        }
      }
      None => rebuilt.write_string(redact_text(part, options))
    }
  }
  rebuilt.to_string()
}

///|
fn parameters_have_custom_rule(
  parameters : String,
  options : RedactionOptions,
) -> Bool {
  parameters
  .split("&")
  .any(fn(raw_part) {
    let part = raw_part.to_owned()
    match part.find("=") {
      Some(equal) => is_custom_query_key(part[:equal].to_owned(), options)
      None => false
    }
  })
}

///|
fn url_has_custom_rule(value : String, options : RedactionOptions) -> Bool {
  let query_at = value.find("?")
  let fragment_at = value.find("#")
  let query_custom = match query_at {
    Some(query) => {
      let end = match fragment_at {
        Some(fragment) => fragment
        None => value.length()
      }
      parameters_have_custom_rule(value[query + 1:end].to_owned(), options)
    }
    None => false
  }
  let fragment_custom = match fragment_at {
    Some(fragment) =>
      parameters_have_custom_rule(value[fragment + 1:].to_owned(), options)
    None => false
  }
  query_custom || fragment_custom
}

///|
fn redact_url(value : String, options : RedactionOptions) -> String {
  let query_at = value.find("?")
  let fragment_at = value.find("#")
  let suffix_start = match query_at {
    Some(query) =>
      match fragment_at {
        Some(fragment) => if query < fragment { query } else { fragment }
        None => query
      }
    None =>
      match fragment_at {
        Some(fragment) => fragment
        None => value.length()
      }
  }
  let base = value[:suffix_start].to_owned()
  let mut redacted_base = base
  match base.find("://") {
    Some(scheme_end) => {
      let authority_start = scheme_end + 3
      match last_at(base, authority_start, base.length()) {
        Some(at) => {
          let end = authority_end(base, authority_start, base.length())
          let credentials = base[authority_start:at].to_owned()
          if at < end &&
            at > authority_start &&
            !is_redaction_marker(credentials) {
            redacted_base = base[:authority_start].to_owned() +
              marker(UrlCredential, credentials, options) +
              base[at:].to_owned()
          }
        }
        None => ()
      }
    }
    None => ()
  }
  let rebuilt = StringBuilder()
  rebuilt.write_string(redacted_base)
  match query_at {
    Some(query) => {
      let query_end = match fragment_at {
        Some(fragment) => fragment
        None => value.length()
      }
      rebuilt.write_char('?')
      rebuilt.write_string(
        redact_parameter_list(value[query + 1:query_end].to_owned(), options),
      )
    }
    None => ()
  }
  match fragment_at {
    Some(fragment) => {
      rebuilt.write_char('#')
      rebuilt.write_string(
        redact_parameter_list(value[fragment + 1:].to_owned(), options),
      )
    }
    None => ()
  }
  rebuilt.to_string()
}

///|
pub fn describe_sensitive_key(
  key : String,
  options? : RedactionOptions,
) -> FindingKind? {
  let options = match options {
    Some(options) => options
    None => default_options()
  }
  classify_header(key, options)
}

///|
pub fn sanitize_text(value : String, options? : RedactionOptions) -> String {
  let options = match options {
    Some(options) => options
    None => default_options()
  }
  redact_text(value, options)
}

///|
pub fn sanitize_url(value : String, options? : RedactionOptions) -> String {
  let options = match options {
    Some(options) => options
    None => default_options()
  }
  redact_url(value, options)
}
