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
/// Select all HAR entries or minimize the trace to one page/entry.
pub(all) enum TraceSelection {
  All
  Page(String)
  Entry(Int)
}

///|
pub fn TraceSelection::page(id : String) -> TraceSelection {
  Page(id)
}

///|
pub fn TraceSelection::entry(index : Int) -> TraceSelection {
  Entry(index)
}

///|
pub fn TraceSelection::description(self : TraceSelection) -> String {
  match self {
    All => "all"
    Page(id) => "page: " + id
    Entry(index) => "entry: " + index.to_string()
  }
}

///|
pub struct RedactionResult {
  sanitized_json : Json
  sanitized_har : String
  report : String
  findings : Array[Finding]
  entry_count : Int
  redaction_count : Int
  source_name : String
  selection : TraceSelection
  source_sha256 : String
  body_policy : BodyPolicy
  redact_emails : Bool
  redact_ip_addresses : Bool
  redact_server_ip : Bool
  custom_rule_count : Int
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
pub fn RedactionResult::source_name(self : RedactionResult) -> String {
  self.source_name
}

///|
pub fn RedactionResult::selection(self : RedactionResult) -> TraceSelection {
  self.selection
}

///|
pub fn RedactionResult::source_sha256(self : RedactionResult) -> String {
  self.source_sha256
}

///|
pub fn RedactionResult::high_finding_count(self : RedactionResult) -> Int {
  self.findings.iter().filter(fn(finding) { finding.severity == High }).count()
}

///|
pub fn RedactionResult::medium_finding_count(self : RedactionResult) -> Int {
  self.findings
  .iter()
  .filter(fn(finding) { finding.severity == Medium })
  .count()
}

///|
pub fn RedactionResult::low_finding_count(self : RedactionResult) -> Int {
  self.findings.iter().filter(fn(finding) { finding.severity == Low }).count()
}

///|
/// Render a CI-friendly JSON audit report.
///
/// The document contains paths, categories, and redaction markers, but never
/// repeats the original sensitive values.
pub fn RedactionResult::audit_json(self : RedactionResult) -> String {
  let findings = Array()
  for finding in self.findings {
    let item = Map([])
    item.set("index", Json::number(finding.index.to_double()))
    item.set("severity", Json::string(finding.severity.to_string()))
    item.set("category", Json::string(finding.kind.to_string()))
    item.set("path", Json::string(finding.path))
    item.set("replacement", Json::string(finding.replacement))
    findings.push(Json::object(item))
  }
  let tool = Map([])
  tool.set("name", Json::string("TraceVeil"))
  tool.set("version", Json::string("0.9.0"))
  let summary = Map([])
  summary.set("entries", Json::number(self.entry_count.to_double()))
  summary.set("findings", Json::number(self.redaction_count.to_double()))
  summary.set("redactions", Json::number(self.redaction_count.to_double()))
  summary.set("high", Json::number(self.high_finding_count().to_double()))
  summary.set("medium", Json::number(self.medium_finding_count().to_double()))
  summary.set("low", Json::number(self.low_finding_count().to_double()))
  let root = Map([])
  root.set("schema_version", Json::number(1.0))
  root.set("tool", Json::object(tool))
  root.set("source", Json::string(self.source_name))
  root.set("selection", Json::string(self.selection.description()))
  root.set("clean", Json::boolean(self.is_clean()))
  root.set("summary", Json::object(summary))
  root.set("findings", Json::array(findings))
  Json::object(root).stringify(indent=2)
}

///|
/// Render a pass/fail verification report without original sensitive values.
pub fn RedactionResult::verification_report(self : RedactionResult) -> String {
  let out = StringBuilder()
  out.write_string("# TraceVeil verification report\n\n")
  out.write_string("- Source: `\{sanitize_markdown(self.source_name)}`\n")
  out.write_string(
    "- Selection: `\{sanitize_markdown(self.selection.description())}`\n",
  )
  out.write_string("- HAR entries checked: \{self.entry_count}\n")
  out.write_string("- Residual findings: \{self.redaction_count}\n")
  out.write_string(
    if self.is_clean() {
      "- Result: **PASS**\n\n"
    } else {
      "- Result: **FAIL**\n\n"
    },
  )
  if self.findings.is_empty() {
    out.write_string(
      "No sensitive fields matched the active rules in this scope.\n",
    )
  } else {
    out.write_string("| # | Severity | Category | HAR path |\n")
    out.write_string("|---|---|---|---|\n")
    for finding in self.findings {
      out.write_string(
        "| \{finding.index} | \{finding.severity} | \{finding.kind} | `\{sanitize_markdown(finding.path)}` |\n",
      )
    }
    out.write_string(
      "\n> Verification is based on the active rule set and cannot prove that unknown secret formats are absent.\n",
    )
  }
  out.to_string()
}

///|
fn sha256_hex(value : String) -> String {
  @crypto.bytes_to_hex_string(@crypto.sha256(@utf8.encode(value)))
}

///|
/// Render a deterministic redaction receipt with input/output digests.
pub fn RedactionResult::receipt_json(
  self : RedactionResult,
  output_name? : String = "sanitized.har",
  verified? : Bool = true,
) -> String {
  let tool = Map([])
  tool.set("name", Json::string("TraceVeil"))
  tool.set("version", Json::string("0.9.0"))
  let source = Map([])
  source.set("name", Json::string(self.source_name))
  source.set("sha256", Json::string(self.source_sha256))
  source.set("entries", Json::number(self.entry_count.to_double()))
  let output = Map([])
  output.set("name", Json::string(output_name))
  output.set("sha256", Json::string(sha256_hex(self.sanitized_har)))
  output.set("entries", Json::number(self.entry_count.to_double()))
  let policy = Map([])
  policy.set("body_policy", Json::string(self.body_policy.to_string()))
  policy.set("redact_emails", Json::boolean(self.redact_emails))
  policy.set("redact_ip_addresses", Json::boolean(self.redact_ip_addresses))
  policy.set("redact_server_ip", Json::boolean(self.redact_server_ip))
  policy.set("custom_rules", Json::number(self.custom_rule_count.to_double()))
  let summary = Map([])
  summary.set("findings", Json::number(self.redaction_count.to_double()))
  summary.set("redactions", Json::number(self.redaction_count.to_double()))
  summary.set("high", Json::number(self.high_finding_count().to_double()))
  summary.set("medium", Json::number(self.medium_finding_count().to_double()))
  summary.set("low", Json::number(self.low_finding_count().to_double()))
  let root = Map([])
  root.set("schema_version", Json::number(1.0))
  root.set("tool", Json::object(tool))
  root.set("source", Json::object(source))
  root.set("output", Json::object(output))
  root.set("selection", Json::string(self.selection.description()))
  root.set("policy", Json::object(policy))
  root.set("summary", Json::object(summary))
  root.set("verified", Json::boolean(verified))
  Json::object(root).stringify(indent=2)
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
