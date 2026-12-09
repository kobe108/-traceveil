///|
/// How TraceVeil treats request and response body text.
pub(all) enum BodyPolicy {
  Redact
  Drop
  Keep
} derive(Eq)

///|
pub extend BodyPolicy with Eq::{not_equal, equal}

///|
pub(all) enum Severity {
  High
  Medium
  Low
} derive(Eq)

///|
pub extend Severity with Eq::{not_equal, equal}

///|
pub(all) enum FindingKind {
  Authorization
  Cookie
  ApiKey
  QuerySecret
  Email
  IpAddress
  BodySecret
  UrlCredential
  ServerIdentifier
  CustomRule
} derive(Eq)

///|
pub extend FindingKind with Eq::{not_equal, equal}

///|
pub struct Finding {
  index : Int
  path : String
  kind : FindingKind
  severity : Severity
  replacement : String
}

///|
pub fn Finding::index(self : Finding) -> Int {
  self.index
}

///|
pub fn Finding::path(self : Finding) -> String {
  self.path
}

///|
pub fn Finding::kind(self : Finding) -> FindingKind {
  self.kind
}

///|
pub fn Finding::severity(self : Finding) -> Severity {
  self.severity
}

///|
pub fn Finding::replacement(self : Finding) -> String {
  self.replacement
}

///|
pub struct RedactionOptions {
  body_policy : BodyPolicy
  redact_emails : Bool
  redact_ip_addresses : Bool
  redact_server_ip : Bool
  rules : RuleConfig
}

///|
pub fn RedactionOptions::new(
  body_policy? : BodyPolicy = Redact,
  redact_emails? : Bool = true,
  redact_ip_addresses? : Bool = true,
  redact_server_ip? : Bool = true,
  rules? : RuleConfig = RuleConfig::empty(),
) -> RedactionOptions {
  { body_policy, redact_emails, redact_ip_addresses, redact_server_ip, rules, }
}

///|
pub fn RedactionOptions::from_rules(rules : RuleConfig) -> RedactionOptions {
  RedactionOptions::new(
    body_policy=rules.body_policy().unwrap_or(Redact),
    redact_emails=rules.redact_emails().unwrap_or(true),
    redact_ip_addresses=rules.redact_ip_addresses().unwrap_or(true),
    rules~,
  )
}

///|
pub fn RedactionOptions::with_body_policy(
  self : RedactionOptions,
  body_policy : BodyPolicy,
) -> RedactionOptions {
  { ..self, body_policy, }
}

///|
pub fn default_options() -> RedactionOptions {
  RedactionOptions::new()
}

///|
pub struct RedactionResult {
  sanitized_json : Json
  sanitized_har : String
  report : String
  findings : Array[Finding]
  entry_count : Int
  redaction_count : Int
}

///|
pub fn RedactionResult::is_clean(self : RedactionResult) -> Bool {
  self.findings.is_empty()
}

///|
pub fn RedactionResult::sanitized_har(self : RedactionResult) -> String {
  self.sanitized_har
}

///|
pub fn RedactionResult::report(self : RedactionResult) -> String {
  self.report
}

///|
pub fn RedactionResult::entry_count(self : RedactionResult) -> Int {
  self.entry_count
}

///|
pub fn RedactionResult::findings(self : RedactionResult) -> Array[Finding] {
  self.findings.copy()
}

///|
pub fn RedactionResult::sanitized_json(self : RedactionResult) -> Json {
  self.sanitized_json
}

///|
pub fn RedactionResult::redaction_count(self : RedactionResult) -> Int {
  self.redaction_count
}

///|
pub fn RedactionResult::high_finding_count(self : RedactionResult) -> Int {
  self.findings.iter().filter(fn(finding) { finding.severity == High }).count()
}

///|
pub impl Show for FindingKind with fn to_string(self : FindingKind) -> String {
  match self {
    Authorization => "authorization"
    Cookie => "cookie"
    ApiKey => "api-key"
    QuerySecret => "query-secret"
    Email => "email"
    IpAddress => "ip-address"
    BodySecret => "body-secret"
    UrlCredential => "url-credential"
    ServerIdentifier => "server-identifier"
    CustomRule => "custom-rule"
  }
}

///|
pub extend FindingKind with Show::{to_string, output}

///|
pub impl Show for Severity with fn to_string(self : Severity) -> String {
  match self {
    High => "high"
    Medium => "medium"
    Low => "low"
  }
}

///|
pub extend Severity with Show::{to_string, output}

///|
pub impl Show for BodyPolicy with fn to_string(self : BodyPolicy) -> String {
  match self {
    Redact => "redact"
    Drop => "drop"
    Keep => "keep"
  }
}

///|
pub extend BodyPolicy with Show::{to_string, output}

///|
pub fn severity_rank(severity : Severity) -> Int {
  match severity {
    High => 3
    Medium => 2
    Low => 1
  }
}
