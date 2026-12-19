///|
pub struct BaselineEntry {
  path : String
  category : String
  replacement : String
}

///|
/// A safe set of accepted TraceVeil findings.
///
/// Entries contain HAR paths, categories, and replacement markers only.
pub struct AuditBaseline {
  entries : Array[BaselineEntry]
}

///|
fn baseline_sort_key(entry : BaselineEntry) -> String {
  entry.path + "\n" + entry.category + "\n" + entry.replacement
}

///|
fn sort_unique_baseline_entries(
  entries : Array[BaselineEntry],
) -> Array[BaselineEntry] {
  entries.sort_by(fn(left, right) {
    baseline_sort_key(left).compare(baseline_sort_key(right))
  })
  let unique : Array[BaselineEntry] = []
  for entry in entries {
    let duplicate = match unique.last() {
      Some(previous) =>
        previous.path == entry.path &&
        previous.category == entry.category &&
        previous.replacement == entry.replacement
      None => false
    }
    if !duplicate {
      unique.push(entry)
    }
  }
  unique
}

///|
pub fn AuditBaseline::from_result(result : RedactionResult) -> AuditBaseline {
  let entries = Array()
  for finding in result.findings {
    entries.push({
      path: finding.path,
      category: finding.kind.to_string(),
      replacement: finding.replacement,
    })
  }
  { entries: sort_unique_baseline_entries(entries), }
}

///|
pub fn AuditBaseline::count(self : AuditBaseline) -> Int32 {
  self.entries.length()
}

///|
pub fn AuditBaseline::is_suppressed(
  self : AuditBaseline,
  finding : Finding,
) -> Bool {
  let category = finding.kind.to_string()
  self.entries
  .iter()
  .any(fn(entry) {
    entry.path == finding.path &&
    entry.category == category &&
    entry.replacement == finding.replacement
  })
}

///|
pub fn AuditBaseline::suppressed_count(
  self : AuditBaseline,
  result : RedactionResult,
) -> Int32 {
  result.findings
  .iter()
  .filter(fn(finding) { self.is_suppressed(finding) })
  .count()
}

///|
pub fn AuditBaseline::new_finding_count(
  self : AuditBaseline,
  result : RedactionResult,
) -> Int32 {
  result.redaction_count - self.suppressed_count(result)
}

///|
pub fn AuditBaseline::new_at_or_above_count(
  self : AuditBaseline,
  result : RedactionResult,
  severity : Severity,
) -> Int32 {
  let threshold = severity_rank(severity)
  result.findings
  .iter()
  .filter(fn(finding) {
    !self.is_suppressed(finding) && severity_rank(finding.severity) >= threshold
  })
  .count()
}

///|
pub fn AuditBaseline::json(self : AuditBaseline) -> String {
  let fingerprints = Array()
  for entry in self.entries {
    let item = Map([])
    item.set("path", Json::string(entry.path))
    item.set("category", Json::string(entry.category))
    item.set("replacement", Json::string(entry.replacement))
    fingerprints.push(Json::object(item))
  }
  let tool = Map([])
  tool.set("name", Json::string("TraceVeil"))
  tool.set("version", Json::string("0.15.0"))
  let root = Map([])
  root.set("schema_version", Json::number(1.0))
  root.set("tool", Json::object(tool))
  root.set("fingerprints", Json::array(fingerprints))
  Json::object(root).stringify(indent=2)
}

///|
fn baseline_json_string(
  object : Map[String, Json],
  field : String,
) -> String raise {
  match object.get(field) {
    Some(Json::String(value)) if !value.is_empty() => value
    Some(Json::String(_)) =>
      fail("TraceVeil baseline field '\{field}' must not be empty")
    _ => fail("TraceVeil baseline field '\{field}' must be a string")
  }
}

///|
/// Parse a version 1 TraceVeil baseline file.
pub fn parse_audit_baseline(source : String) -> AuditBaseline raise {
  let parsed = @json.parse(source)
  let object = match parsed {
    Json::Object(object) => object
    _ => fail("TraceVeil baseline must be a JSON object")
  }
  match object.get("schema_version") {
    Some(Json::Number(value, ..)) if value == 1.0 => ()
    Some(_) => fail("TraceVeil baseline schema_version must be 1")
    None => fail("TraceVeil baseline is missing schema_version")
  }
  let items = match object.get("fingerprints") {
    Some(Json::Array(items)) => items
    _ => fail("TraceVeil baseline fingerprints must be an array")
  }
  let entries = Array()
  for item in items {
    let entry = match item {
      Json::Object(entry) => entry
      _ => fail("TraceVeil baseline fingerprints must contain objects")
    }
    let path = baseline_json_string(entry, "path")
    let category = baseline_json_string(entry, "category")
    let replacement = baseline_json_string(entry, "replacement")
    entries.push({ path, category, replacement, })
  }
  { entries: sort_unique_baseline_entries(entries), }
}
