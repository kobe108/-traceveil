///|
/// How TraceVeil treats request and response body text.
#derive(Eq)
pub(all) enum BodyPolicy {
  Redact
  Drop
  Keep
}

///|
pub extend BodyPolicy with Eq::{not_equal, equal}

///|
#derive(Eq)
pub(all) enum Severity {
  High
  Medium
  Low
}

///|
pub extend Severity with Eq::{not_equal, equal}

///|
#derive(Eq)
pub(all) enum MarkerMode {
  Standard
  Hmac
}

///|
pub extend MarkerMode with Eq::{not_equal, equal}

///|
#derive(Eq)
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
}

///|
pub extend FindingKind with Eq::{not_equal, equal}

///|
pub struct Finding {
  index : Int32
  path : String
  kind : FindingKind
  severity : Severity
  replacement : String
}

///|
pub fn Finding::index(self : Finding) -> Int32 {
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
  marker_key : String?
  rules : RuleConfig
}

///|
pub fn RedactionOptions::new(
  body_policy~ : BodyPolicy = Redact,
  redact_emails~ : Bool = true,
  redact_ip_addresses~ : Bool = true,
  redact_server_ip~ : Bool = true,
  marker_key~ : String? = None,
  rules~ : RuleConfig = RuleConfig::empty(),
) -> RedactionOptions {
  {
    body_policy,
    redact_emails,
    redact_ip_addresses,
    redact_server_ip,
    marker_key,
    rules,
  }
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
/// Use an explicit key to generate HMAC-SHA256 marker fingerprints.
///
/// The key is never included in output. Callers should load it from a secret
/// source and supply at least 16 characters.
pub fn RedactionOptions::with_marker_key(
  self : RedactionOptions,
  marker_key : String,
) -> RedactionOptions {
  { ..self, marker_key: Some(marker_key), }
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
  Entry(Int32)
}

///|
pub fn TraceSelection::page(id : String) -> TraceSelection {
  Page(id)
}

///|
pub fn TraceSelection::entry(index : Int32) -> TraceSelection {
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
  entry_count : Int32
  redaction_count : Int32
  source_name : String
  selection : TraceSelection
  source_sha256 : String
  body_policy : BodyPolicy
  redact_emails : Bool
  redact_ip_addresses : Bool
  redact_server_ip : Bool
  marker_mode : MarkerMode
  fingerprint_length : Int32
  custom_rule_count : Int32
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
pub fn RedactionResult::entry_count(self : RedactionResult) -> Int32 {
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
pub fn RedactionResult::redaction_count(self : RedactionResult) -> Int32 {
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
pub fn RedactionResult::marker_mode(self : RedactionResult) -> MarkerMode {
  self.marker_mode
}

///|
pub fn RedactionResult::fingerprint_length(self : RedactionResult) -> Int32 {
  self.fingerprint_length
}

///|
pub fn RedactionResult::high_finding_count(self : RedactionResult) -> Int32 {
  self.findings.iter().filter(fn(finding) { finding.severity == High }).count()
}

///|
pub fn RedactionResult::medium_finding_count(self : RedactionResult) -> Int32 {
  self.findings
  .iter()
  .filter(fn(finding) { finding.severity == Medium })
  .count()
}

///|
pub fn RedactionResult::low_finding_count(self : RedactionResult) -> Int32 {
  self.findings.iter().filter(fn(finding) { finding.severity == Low }).count()
}

///|
pub fn RedactionResult::at_or_above_count(
  self : RedactionResult,
  severity : Severity,
) -> Int32 {
  let threshold = severity_rank(severity)
  self.findings
  .iter()
  .filter(fn(finding) { severity_rank(finding.severity) >= threshold })
  .count()
}

///|
/// Render a CI-friendly JSON audit report.
///
/// The document contains paths, categories, and redaction markers, but never
/// repeats the original sensitive values.
pub fn RedactionResult::audit_json(self : RedactionResult) -> String {
  self.audit_json_internal(None)
}

///|
/// Render a JSON audit with baseline suppression state for each finding.
pub fn RedactionResult::audit_json_with_baseline(
  self : RedactionResult,
  baseline : AuditBaseline,
) -> String {
  self.audit_json_internal(Some(baseline))
}

///|
fn RedactionResult::audit_json_internal(
  self : RedactionResult,
  baseline : AuditBaseline?,
) -> String {
  let suppressed_count = match baseline {
    Some(baseline) => baseline.suppressed_count(self)
    None => 0
  }
  let findings = Array()
  for finding in self.findings {
    let suppressed = match baseline {
      Some(baseline) => baseline.is_suppressed(finding)
      None => false
    }
    let item = Map([])
    item.set("index", Json::number(finding.index.to_double()))
    item.set("severity", Json::string(finding.severity.to_string()))
    item.set("category", Json::string(finding.kind.to_string()))
    item.set("path", Json::string(finding.path))
    item.set("replacement", Json::string(finding.replacement))
    item.set("suppressed", Json::boolean(suppressed))
    findings.push(Json::object(item))
  }
  let tool = Map([])
  tool.set("name", Json::string("TraceVeil"))
  tool.set("version", Json::string("0.15.0"))
  let summary = Map([])
  summary.set("entries", Json::number(self.entry_count.to_double()))
  summary.set("findings", Json::number(self.redaction_count.to_double()))
  summary.set("redactions", Json::number(self.redaction_count.to_double()))
  summary.set("high", Json::number(self.high_finding_count().to_double()))
  summary.set("medium", Json::number(self.medium_finding_count().to_double()))
  summary.set("low", Json::number(self.low_finding_count().to_double()))
  summary.set("suppressed", Json::number(suppressed_count.to_double()))
  summary.set(
    "new_findings",
    Json::number((self.redaction_count - suppressed_count).to_double()),
  )
  let root = Map([])
  root.set("schema_version", Json::number(1.0))
  root.set("tool", Json::object(tool))
  root.set("source", Json::string(self.source_name))
  root.set("selection", Json::string(self.selection.description()))
  root.set("clean", Json::boolean(self.is_clean()))
  root.set("baseline_applied", Json::boolean(baseline is Some(_)))
  root.set("summary", Json::object(summary))
  root.set("findings", Json::array(findings))
  Json::object(root).stringify(indent=2)
}

///|
fn sarif_rule_id(kind : FindingKind) -> String {
  "traceveil/" + kind.to_string()
}

///|
fn sarif_rule_index(kind : FindingKind) -> Int32 {
  match kind {
    Authorization => 0
    Cookie => 1
    ApiKey => 2
    QuerySecret => 3
    Email => 4
    IpAddress => 5
    BodySecret => 6
    UrlCredential => 7
    ServerIdentifier => 8
    CustomRule => 9
  }
}

///|
fn sarif_rule_name(kind : FindingKind) -> String {
  match kind {
    Authorization => "Authorization credential"
    Cookie => "Session cookie"
    ApiKey => "API key"
    QuerySecret => "Query credential"
    Email => "Email address"
    IpAddress => "Client IP address"
    BodySecret => "Body credential"
    UrlCredential => "URL user-info credential"
    ServerIdentifier => "Server identifier"
    CustomRule => "Organization-specific credential"
  }
}

///|
fn sarif_rule_help(kind : FindingKind) -> String {
  match kind {
    Authorization =>
      "Remove authorization grants before sharing the trace and rotate exposed credentials."
    Cookie =>
      "Redact Cookie and Set-Cookie values, then rotate exposed session identifiers."
    ApiKey =>
      "Revoke exposed API keys and replace them with a stable redaction marker."
    QuerySecret =>
      "Move credentials and system identifiers out of URLs and rotate exposed query secrets."
    Email =>
      "Treat email addresses as personal data and redact them unless disclosure is explicitly approved."
    IpAddress =>
      "Review whether client IP addresses are necessary for the diagnostic scenario."
    BodySecret =>
      "Redact passwords, tokens, one-time codes, and credentials in request or response bodies."
    UrlCredential =>
      "Remove user-info credentials embedded in URLs and rotate the affected accounts."
    ServerIdentifier =>
      "Redact infrastructure identifiers unless they are required for diagnosis."
    CustomRule =>
      "Review the organization-specific rule match and rotate any exposed credential."
  }
}

///|
fn sarif_level(severity : Severity) -> String {
  match severity {
    High => "error"
    Medium => "warning"
    Low => "note"
  }
}

///|
fn sarif_hex_digit(value : Int32) -> Char {
  if value < 10 {
    (value + '0'.to_int()).unsafe_to_char()
  } else {
    (value - 10 + 'A'.to_int()).unsafe_to_char()
  }
}

///|
fn sarif_uri_hex(char : Char) -> String {
  let value = char.to_int()
  let out = StringBuilder()
  out.write_char('%')
  out.write_char(sarif_hex_digit((value >> 4) & 15))
  out.write_char(sarif_hex_digit(value & 15))
  out.to_string()
}

///|
fn sarif_artifact_uri(value : String) -> String {
  let mut start = 0
  let mut position = 0
  for char in value {
    if char == '/' || char == '\\' {
      start = position + 1
    }
    position += 1
  }
  let basename = value[start:].to_owned()
  let out = StringBuilder()
  for char in basename {
    match char {
      ' ' | '"' | '#' | '%' | '?' | '[' | ']' =>
        out.write_string(sarif_uri_hex(char))
      '\\' => out.write_char('/')
      _ => out.write_char(char)
    }
  }
  out.to_string()
}

///|
fn sarif_fingerprint(source_name : String, finding : Finding) -> String {
  let identity = source_name +
    "\n" +
    finding.path +
    "\n" +
    finding.kind.to_string()
  sha256_hex(identity)[:16].to_owned()
}

///|
/// Render SARIF 2.1.0 for CI and security-code-scanning integrations.
///
/// Results contain safe HAR paths and markers, never the original values.
pub fn RedactionResult::sarif_json(self : RedactionResult) -> String {
  self.sarif_json_internal(None)
}

///|
/// Render SARIF 2.1.0 with accepted suppressions for baseline findings.
pub fn RedactionResult::sarif_json_with_baseline(
  self : RedactionResult,
  baseline : AuditBaseline,
) -> String {
  self.sarif_json_internal(Some(baseline))
}

///|
fn RedactionResult::sarif_json_internal(
  self : RedactionResult,
  baseline : AuditBaseline?,
) -> String {
  let suppressed_count = match baseline {
    Some(baseline) => baseline.suppressed_count(self)
    None => 0
  }
  let rules = Array()
  let kinds : Array[FindingKind] = [
    Authorization,
    Cookie,
    ApiKey,
    QuerySecret,
    Email,
    IpAddress,
    BodySecret,
    UrlCredential,
    ServerIdentifier,
    CustomRule,
  ]
  for kind in kinds {
    let rule = Map([])
    rule.set("id", Json::string(sarif_rule_id(kind)))
    rule.set("name", Json::string(sarif_rule_name(kind)))
    let short_description = Map([])
    short_description.set("text", Json::string(sarif_rule_name(kind)))
    rule.set("shortDescription", Json::object(short_description))
    let help = Map([])
    help.set("text", Json::string(sarif_rule_help(kind)))
    rule.set("help", Json::object(help))
    rule.set(
      "helpUri",
      Json::string("https://github.com/kobe108/-traceveil#what-it-detects"),
    )
    let configuration = Map([])
    configuration.set("level", Json::string(sarif_level(severity_for(kind))))
    rule.set("defaultConfiguration", Json::object(configuration))
    rules.push(Json::object(rule))
  }
  let results = Array()
  for finding in self.findings {
    let suppressed = match baseline {
      Some(baseline) => baseline.is_suppressed(finding)
      None => false
    }
    let artifact = Map([])
    artifact.set("uri", Json::string(sarif_artifact_uri(self.source_name)))
    let region = Map([])
    region.set("startLine", Json::number(1.0))
    region.set("startColumn", Json::number(1.0))
    let physical = Map([])
    physical.set("artifactLocation", Json::object(artifact))
    physical.set("region", Json::object(region))
    let logical = Map([])
    logical.set("name", Json::string(finding.path))
    logical.set("fullyQualifiedName", Json::string(finding.path))
    logical.set("kind", Json::string("data"))
    let location = Map([])
    location.set("physicalLocation", Json::object(physical))
    location.set("logicalLocations", Json::array([Json::object(logical)]))
    let message = Map([])
    message.set(
      "text",
      Json::string(
        "TraceVeil detected a \{finding.kind.to_string()} value at \{finding.path}. The original value is intentionally omitted.",
      ),
    )
    let fingerprints = Map([])
    fingerprints.set(
      "traceveil/v1",
      Json::string(sarif_fingerprint(self.source_name, finding)),
    )
    let properties = Map([])
    properties.set("category", Json::string(finding.kind.to_string()))
    properties.set("severity", Json::string(finding.severity.to_string()))
    properties.set("harPath", Json::string(finding.path))
    properties.set("replacement", Json::string(finding.replacement))
    properties.set("suppressed", Json::boolean(suppressed))
    let result = Map([])
    result.set("ruleId", Json::string(sarif_rule_id(finding.kind)))
    result.set(
      "ruleIndex",
      Json::number(sarif_rule_index(finding.kind).to_double()),
    )
    result.set("level", Json::string(sarif_level(finding.severity)))
    result.set("message", Json::object(message))
    result.set("locations", Json::array([Json::object(location)]))
    result.set("partialFingerprints", Json::object(fingerprints))
    result.set("properties", Json::object(properties))
    match baseline {
      Some(_) =>
        result.set(
          "baselineState",
          Json::string(if suppressed { "unchanged" } else { "new" }),
        )
      None => ()
    }
    if suppressed {
      let suppression = Map([])
      suppression.set("kind", Json::string("external"))
      suppression.set("status", Json::string("accepted"))
      suppression.set(
        "justification",
        Json::string("Matched an accepted TraceVeil baseline fingerprint."),
      )
      result.set("suppressions", Json::array([Json::object(suppression)]))
    }
    results.push(Json::object(result))
  }
  let invocation = Map([])
  invocation.set("executionSuccessful", Json::boolean(true))
  let run_properties = Map([])
  run_properties.set("source", Json::string(self.source_name))
  run_properties.set("selection", Json::string(self.selection.description()))
  run_properties.set("entries", Json::number(self.entry_count.to_double()))
  run_properties.set("findings", Json::number(self.redaction_count.to_double()))
  run_properties.set("clean", Json::boolean(self.is_clean()))
  run_properties.set("baselineApplied", Json::boolean(baseline is Some(_)))
  run_properties.set("suppressed", Json::number(suppressed_count.to_double()))
  run_properties.set(
    "newFindings",
    Json::number((self.redaction_count - suppressed_count).to_double()),
  )
  let driver = Map([])
  driver.set("name", Json::string("TraceVeil"))
  driver.set("version", Json::string("0.15.0"))
  driver.set("semanticVersion", Json::string("0.15.0"))
  driver.set(
    "informationUri",
    Json::string("https://github.com/kobe108/-traceveil"),
  )
  driver.set("rules", Json::array(rules))
  let tool = Map([])
  tool.set("driver", Json::object(driver))
  let run = Map([])
  run.set("tool", Json::object(tool))
  run.set("invocations", Json::array([Json::object(invocation)]))
  run.set("results", Json::array(results))
  run.set("columnKind", Json::string("unicodeCodePoints"))
  run.set("properties", Json::object(run_properties))
  let root = Map([])
  root.set(
    "$schema",
    Json::string("https://json.schemastore.org/sarif-2.1.0.json"),
  )
  root.set("version", Json::string("2.1.0"))
  root.set("runs", Json::array([Json::object(run)]))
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
  output_name~ : String = "sanitized.har",
  verified~ : Bool = true,
) -> String {
  let tool = Map([])
  tool.set("name", Json::string("TraceVeil"))
  tool.set("version", Json::string("0.15.0"))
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
  policy.set("marker_mode", Json::string(self.marker_mode.to_string()))
  policy.set(
    "fingerprint_length",
    Json::number(self.fingerprint_length.to_double()),
  )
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
pub impl Show for MarkerMode with fn to_string(self : MarkerMode) -> String {
  match self {
    Standard => "sha256-prefix"
    Hmac => "hmac-sha256"
  }
}

///|
pub extend MarkerMode with Show::{to_string, output}

///|
pub fn severity_rank(severity : Severity) -> Int32 {
  match severity {
    High => 3
    Medium => 2
    Low => 1
  }
}
