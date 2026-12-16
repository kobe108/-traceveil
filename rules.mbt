///|
/// Optional project-specific rules loaded from `.traceveil.json`.
pub struct RuleConfig {
  sensitive_headers : Array[String]
  sensitive_query_keys : Array[String]
  sensitive_body_keys : Array[String]
  allowed_keys : Array[String]
  body_policy_value : BodyPolicy?
  redact_emails_value : Bool?
  redact_ip_addresses_value : Bool?
}

///|
pub fn RuleConfig::empty() -> RuleConfig {
  {
    sensitive_headers: [],
    sensitive_query_keys: [],
    sensitive_body_keys: [],
    allowed_keys: [],
    body_policy_value: None,
    redact_emails_value: None,
    redact_ip_addresses_value: None,
  }
}

///|
pub fn RuleConfig::body_policy(self : RuleConfig) -> BodyPolicy? {
  self.body_policy_value
}

///|
pub fn RuleConfig::redact_emails(self : RuleConfig) -> Bool? {
  self.redact_emails_value
}

///|
pub fn RuleConfig::redact_ip_addresses(self : RuleConfig) -> Bool? {
  self.redact_ip_addresses_value
}

///|
pub fn RuleConfig::sensitive_header_count(self : RuleConfig) -> Int32 {
  self.sensitive_headers.length()
}

///|
pub fn RuleConfig::sensitive_query_key_count(self : RuleConfig) -> Int32 {
  self.sensitive_query_keys.length()
}

///|
pub fn RuleConfig::sensitive_body_key_count(self : RuleConfig) -> Int32 {
  self.sensitive_body_keys.length()
}

///|
pub fn RuleConfig::allowed_key_count(self : RuleConfig) -> Int32 {
  self.allowed_keys.length()
}

///|
fn json_string_array(
  object : Map[String, Json],
  field : String,
) -> Array[String] raise {
  match object.get(field) {
    None => []
    Some(Json::Array(items)) => {
      let result = Array()
      for index, item in items {
        match item {
          Json::String(value) =>
            if normalize_key(value).is_empty() {
              fail(
                "TraceVeil config field '\{field}' contains an empty rule at index \{index}",
              )
            } else {
              result.push(value)
            }
          _ =>
            fail(
              "TraceVeil config field '\{field}' must contain only strings (index \{index})",
            )
        }
      }
      result
    }
    Some(_) =>
      fail("TraceVeil config field '\{field}' must be an array of strings")
  }
}

///|
fn json_optional_bool(
  object : Map[String, Json],
  field : String,
) -> Bool? raise {
  match object.get(field) {
    None => None
    Some(Json::True) => Some(true)
    Some(Json::False) => Some(false)
    Some(_) => fail("TraceVeil config field '\{field}' must be a boolean")
  }
}

///|
fn parse_config_body_policy(value : String) -> BodyPolicy raise {
  match value {
    "redact" => Redact
    "drop" => Drop
    "keep" => Keep
    _ => fail("TraceVeil config body_policy must be one of: redact, drop, keep")
  }
}

///|
fn json_optional_body_policy(object : Map[String, Json]) -> BodyPolicy? raise {
  match object.get("body_policy") {
    None => None
    Some(Json::String(value)) => Some(parse_config_body_policy(value))
    Some(_) => fail("TraceVeil config field 'body_policy' must be a string")
  }
}

///|
/// Parse a version 1 TraceVeil rule configuration.
///
/// Unknown top-level fields are ignored so future config additions remain
/// forward-compatible.
pub fn parse_rule_config(source : String) -> RuleConfig raise {
  let parsed = @json.parse(source)
  let object = match parsed {
    Json::Object(object) => object
    _ => fail("TraceVeil config must be a JSON object")
  }
  let version = match object.get("version") {
    Some(Json::Number(value, ..)) if value == 1.0 => 1
    Some(_) => fail("TraceVeil config version must be 1")
    None => fail("TraceVeil config is missing the required 'version' field")
  }
  let _ = version
  {
    sensitive_headers: json_string_array(object, "sensitive_headers"),
    sensitive_query_keys: json_string_array(object, "sensitive_query_keys"),
    sensitive_body_keys: json_string_array(object, "sensitive_body_keys"),
    allowed_keys: json_string_array(object, "allowed_keys"),
    body_policy_value: json_optional_body_policy(object),
    redact_emails_value: json_optional_bool(object, "redact_emails"),
    redact_ip_addresses_value: json_optional_bool(object, "redact_ip_addresses"),
  }
}
