///|
#derive(Eq)
pub(all) enum TraceChangeKind {
  Added
  Removed
  StatusChanged
  DurationChanged
}

///|
pub extend TraceChangeKind with Eq::{not_equal, equal}

///|
pub struct TraceChange {
  kind : TraceChangeKind
  http_method : String
  host : String
  path : String
  baseline_status : Int32?
  candidate_status : Int32?
  baseline_time : Double?
  candidate_time : Double?
}

///|
pub fn TraceChange::kind(self : TraceChange) -> TraceChangeKind {
  self.kind
}

///|
pub fn TraceChange::http_method(self : TraceChange) -> String {
  self.http_method
}

///|
pub fn TraceChange::host(self : TraceChange) -> String {
  self.host
}

///|
pub fn TraceChange::path(self : TraceChange) -> String {
  self.path
}

///|
pub fn TraceChange::baseline_status(self : TraceChange) -> Int32? {
  self.baseline_status
}

///|
pub fn TraceChange::candidate_status(self : TraceChange) -> Int32? {
  self.candidate_status
}

///|
pub fn TraceChange::baseline_time(self : TraceChange) -> Double? {
  self.baseline_time
}

///|
pub fn TraceChange::candidate_time(self : TraceChange) -> Double? {
  self.candidate_time
}

///|
pub impl Show for TraceChangeKind with fn to_string(self : TraceChangeKind) -> String {
  match self {
    Added => "added"
    Removed => "removed"
    StatusChanged => "status-changed"
    DurationChanged => "duration-changed"
  }
}

///|
pub extend TraceChangeKind with Show::{to_string, output}

///|
pub struct TraceComparison {
  baseline_name : String
  candidate_name : String
  baseline_entries : Int32
  candidate_entries : Int32
  changes : Array[TraceChange]
}

///|
pub fn TraceComparison::baseline_name(self : TraceComparison) -> String {
  self.baseline_name
}

///|
pub fn TraceComparison::candidate_name(self : TraceComparison) -> String {
  self.candidate_name
}

///|
pub fn TraceComparison::baseline_entries(self : TraceComparison) -> Int32 {
  self.baseline_entries
}

///|
pub fn TraceComparison::candidate_entries(self : TraceComparison) -> Int32 {
  self.candidate_entries
}

///|
pub fn TraceComparison::changes(self : TraceComparison) -> Array[TraceChange] {
  self.changes.copy()
}

///|
pub fn TraceComparison::change_count(self : TraceComparison) -> Int32 {
  self.changes.length()
}

///|
pub fn TraceComparison::is_identical(self : TraceComparison) -> Bool {
  self.changes.is_empty()
}

///|
fn compare_count(comparison : TraceComparison, kind : TraceChangeKind) -> Int32 {
  comparison.changes.iter().filter(fn(change) { change.kind == kind }).count()
}

///|
pub fn TraceComparison::added_count(self : TraceComparison) -> Int32 {
  compare_count(self, Added)
}

///|
pub fn TraceComparison::removed_count(self : TraceComparison) -> Int32 {
  compare_count(self, Removed)
}

///|
pub fn TraceComparison::status_change_count(self : TraceComparison) -> Int32 {
  compare_count(self, StatusChanged)
}

///|
pub fn TraceComparison::duration_change_count(self : TraceComparison) -> Int32 {
  compare_count(self, DurationChanged)
}

///|
priv struct TraceEntrySnapshot {
  http_method : String
  host : String
  path : String
  status : Int32
  time : Double
}

///|
fn ascii_upper(value : String) -> String {
  let out = StringBuilder()
  for char in value {
    if char >= 'a' && char <= 'z' {
      out.write_char((char.to_int() - 32).unsafe_to_char())
    } else {
      out.write_char(char)
    }
  }
  out.to_string()
}

///|
fn url_suffix_start(value : String) -> Int32 {
  let query = value.find("?")
  let fragment = value.find("#")
  match query {
    Some(query) =>
      match fragment {
        Some(fragment) => if query < fragment { query } else { fragment }
        None => query
      }
    None =>
      match fragment {
        Some(fragment) => fragment
        None => value.length()
      }
  }
}

///|
fn split_request_url(value : String) -> (String, String) {
  let limit = url_suffix_start(value)
  let base = value[:limit].to_owned()
  match base.find("://") {
    Some(scheme_end) => {
      let authority_start = scheme_end + 3
      let authority_end = authority_end(base, authority_start, base.length())
      let mut host = base[authority_start:authority_end].to_owned()
      match last_at(host, 0, host.length()) {
        Some(at) => host = host[at + 1:].to_owned()
        None => ()
      }
      let path = if authority_end < base.length() {
        base[authority_end:].to_owned()
      } else {
        "/"
      }
      (ascii_lower(host), path)
    }
    None => if base.has_prefix("/") { ("", base) } else { ("", "/" + base) }
  }
}

///|
fn entry_snapshot(
  entry : Json,
  index : Int32,
  source_name : String,
) -> TraceEntrySnapshot raise {
  let object = match entry {
    Json::Object(object) => object
    _ => fail("\{source_name}: entry \{index} must be an object")
  }
  let request = match object.get("request") {
    Some(Json::Object(request)) => request
    _ => fail("\{source_name}: entry \{index} is missing request")
  }
  let response = match object.get("response") {
    Some(Json::Object(response)) => response
    _ => fail("\{source_name}: entry \{index} is missing response")
  }
  let http_method = match request.get("method") {
    Some(Json::String(value)) => ascii_upper(value)
    _ => fail("\{source_name}: entry \{index} is missing request.method")
  }
  let url = match request.get("url") {
    Some(Json::String(url)) => url
    _ => fail("\{source_name}: entry \{index} is missing request.url")
  }
  let status = match response.get("status") {
    Some(Json::Number(value, ..)) => value.to_int()
    _ => fail("\{source_name}: entry \{index} is missing response.status")
  }
  let time = match object.get("time") {
    Some(Json::Number(value, ..)) => value
    _ => 0.0
  }
  let (host, path) = split_request_url(url)
  { http_method, host, path, status, time, }
}

///|
fn snapshots_from_har(
  source : String,
  source_name : String,
) -> Array[TraceEntrySnapshot] raise {
  let parsed = @json.parse(source)
  let root = match parsed {
    Json::Object(root) => root
    _ => fail("\{source_name}: expected a HAR object")
  }
  let log = match root.get("log") {
    Some(Json::Object(log)) => log
    _ => fail("\{source_name}: missing log object")
  }
  let entries = match log.get("entries") {
    Some(Json::Array(entries)) => entries
    _ => fail("\{source_name}: log.entries must be an array")
  }
  let result = Array()
  for index, entry in entries {
    result.push(entry_snapshot(entry, index, source_name))
  }
  result
}

///|
fn snapshot_key(entry : TraceEntrySnapshot) -> String {
  entry.http_method + " " + entry.host + entry.path
}

///|
fn find_candidate(
  candidates : Array[TraceEntrySnapshot],
  used : Array[Bool],
  key : String,
) -> Int32? {
  for index, candidate in candidates {
    if !used[index] && snapshot_key(candidate) == key {
      return Some(index)
    }
  }
  None
}

///|
fn duration_is_change(baseline : Double, candidate : Double) -> Bool {
  let delta = candidate - baseline
  let absolute = if delta < 0.0 { -delta } else { delta }
  absolute >= 20.0 && (baseline <= 0.0 || absolute >= baseline * 0.2)
}

///|
fn change_from_snapshot(
  kind : TraceChangeKind,
  entry : TraceEntrySnapshot,
) -> TraceChange {
  {
    kind,
    http_method: entry.http_method,
    host: entry.host,
    path: entry.path,
    baseline_status: if kind == Removed {
      Some(entry.status)
    } else {
      None
    },
    candidate_status: if kind == Added {
      Some(entry.status)
    } else {
      None
    },
    baseline_time: if kind == Removed {
      Some(entry.time)
    } else {
      None
    },
    candidate_time: if kind == Added {
      Some(entry.time)
    } else {
      None
    },
  }
}

///|
fn optional_change(
  kind : TraceChangeKind,
  baseline : TraceEntrySnapshot,
  candidate : TraceEntrySnapshot,
) -> TraceChange {
  {
    kind,
    http_method: candidate.http_method,
    host: candidate.host,
    path: candidate.path,
    baseline_status: Some(baseline.status),
    candidate_status: Some(candidate.status),
    baseline_time: Some(baseline.time),
    candidate_time: Some(candidate.time),
  }
}

///|
/// Compare two sanitized HAR traces by method, host, path, status, and timing.
pub fn compare_har(
  baseline_source : String,
  candidate_source : String,
  baseline_name~ : String = "baseline.har",
  candidate_name~ : String = "candidate.har",
) -> TraceComparison raise {
  let baseline = snapshots_from_har(baseline_source, baseline_name)
  let candidate = snapshots_from_har(candidate_source, candidate_name)
  let used = Array()
  for _ in candidate {
    used.push(false)
  }
  let changes = Array()
  for baseline_entry in baseline {
    match find_candidate(candidate, used, snapshot_key(baseline_entry)) {
      Some(index) => {
        used[index] = true
        let candidate_entry = candidate[index]
        if baseline_entry.status != candidate_entry.status {
          changes.push(
            optional_change(StatusChanged, baseline_entry, candidate_entry),
          )
        }
        if duration_is_change(baseline_entry.time, candidate_entry.time) {
          changes.push(
            optional_change(DurationChanged, baseline_entry, candidate_entry),
          )
        }
      }
      None => changes.push(change_from_snapshot(Removed, baseline_entry))
    }
  }
  for index, candidate_entry in candidate {
    if !used[index] {
      changes.push(change_from_snapshot(Added, candidate_entry))
    }
  }
  {
    baseline_name,
    candidate_name,
    baseline_entries: baseline.length(),
    candidate_entries: candidate.length(),
    changes,
  }
}

///|
fn json_optional_int(value : Int32?) -> Json {
  match value {
    Some(value) => Json::number(value.to_double())
    None => Json::null()
  }
}

///|
fn json_optional_double(value : Double?) -> Json {
  match value {
    Some(value) => Json::number(value)
    None => Json::null()
  }
}

///|
fn change_json(change : TraceChange) -> Json {
  let object = Map([])
  object.set("kind", Json::string(change.kind.to_string()))
  object.set("method", Json::string(change.http_method))
  object.set("host", Json::string(change.host))
  object.set("path", Json::string(change.path))
  object.set("baseline_status", json_optional_int(change.baseline_status))
  object.set("candidate_status", json_optional_int(change.candidate_status))
  object.set("baseline_time", json_optional_double(change.baseline_time))
  object.set("candidate_time", json_optional_double(change.candidate_time))
  Json::object(object)
}

///|
pub fn TraceComparison::json(self : TraceComparison) -> String {
  let changes = Array()
  for change in self.changes {
    changes.push(change_json(change))
  }
  let tool = Map([])
  tool.set("name", Json::string("TraceVeil"))
  tool.set("version", Json::string("0.13.1"))
  let summary = Map([])
  summary.set(
    "baseline_entries",
    Json::number(self.baseline_entries.to_double()),
  )
  summary.set(
    "candidate_entries",
    Json::number(self.candidate_entries.to_double()),
  )
  summary.set("changes", Json::number(self.changes.length().to_double()))
  summary.set("added", Json::number(self.added_count().to_double()))
  summary.set("removed", Json::number(self.removed_count().to_double()))
  summary.set(
    "status_changed",
    Json::number(self.status_change_count().to_double()),
  )
  summary.set(
    "duration_changed",
    Json::number(self.duration_change_count().to_double()),
  )
  let root = Map([])
  root.set("schema_version", Json::number(1.0))
  root.set("tool", Json::object(tool))
  root.set("baseline", Json::string(self.baseline_name))
  root.set("candidate", Json::string(self.candidate_name))
  root.set("identical", Json::boolean(self.is_identical()))
  root.set("summary", Json::object(summary))
  root.set("changes", Json::array(changes))
  Json::object(root).stringify(indent=2)
}

///|
fn format_optional_int(value : Int32?) -> String {
  match value {
    Some(value) => value.to_string()
    None => "—"
  }
}

///|
fn format_optional_double(value : Double?) -> String {
  match value {
    Some(value) => {
      let rounded = (value * 10.0).to_int().to_double() / 10.0
      rounded.to_string() + " ms"
    }
    None => "—"
  }
}

///|
pub fn TraceComparison::report(self : TraceComparison) -> String {
  let out = StringBuilder()
  out.write_string("# TraceVeil HAR comparison\n\n")
  out.write_string("- Baseline: `\{sanitize_markdown(self.baseline_name)}`\n")
  out.write_string("- Candidate: `\{sanitize_markdown(self.candidate_name)}`\n")
  out.write_string("- Baseline entries: \{self.baseline_entries}\n")
  out.write_string("- Candidate entries: \{self.candidate_entries}\n")
  out.write_string(
    if self.is_identical() {
      "- Result: **identical**\n\n"
    } else {
      "- Result: **changed**\n\n"
    },
  )
  out.write_string(
    "- Changes: \{self.change_count()} (\{self.added_count()} added, \{self.removed_count()} removed, \{self.status_change_count()} status, \{self.duration_change_count()} duration)\n\n",
  )
  if self.changes.is_empty() {
    out.write_string(
      "No endpoint, status, or significant duration changes were found.\n",
    )
  } else {
    out.write_string("| Change | Method | Host | Path | Status | Time |\n")
    out.write_string("|---|---|---|---|---|---|\n")
    for change in self.changes {
      out.write_string(
        "| \{change.kind} | \{sanitize_markdown(change.http_method)} | `\{sanitize_markdown(change.host)}` | `\{sanitize_markdown(change.path)}` | \{format_optional_int(change.baseline_status)} → \{format_optional_int(change.candidate_status)} | \{format_optional_double(change.baseline_time)} → \{format_optional_double(change.candidate_time)} |\n",
      )
    }
    out.write_string(
      "\n> Request matching uses method, host, and path without query parameters. Duration changes are reported when the absolute difference is at least 20 ms and 20% of the baseline.\n",
    )
  }
  out.to_string()
}

///|
let comparison_default_changes = 100

///|
let comparison_hard_change_limit = 250

///|
/// Render a self-contained HTML comparison report.
pub fn TraceComparison::html(
  self : TraceComparison,
  max_changes~ : Int32 = comparison_default_changes,
) -> String {
  let limit = if max_changes < 0 {
    0
  } else if max_changes > comparison_hard_change_limit {
    comparison_hard_change_limit
  } else {
    max_changes
  }
  let displayed = if self.changes.length() < limit {
    self.changes.length()
  } else {
    limit
  }
  let out = StringBuilder()
  out.write_string(
    "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n",
  )
  out.write_string(
    "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n",
  )
  out.write_string(
    "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'\">\n",
  )
  out.write_string("<title>TraceVeil HAR comparison</title>\n<style>\n")
  out.write_string(
    ":root{color-scheme:light dark;--bg:#f4f6fb;--panel:#fff;--text:#13203a;--muted:#66708a;--line:#dfe4ef;--accent:#6436d8;--danger:#b42318;--ok:#176b3a}@media(prefers-color-scheme:dark){:root{--bg:#10131c;--panel:#181d2a;--text:#edf0f7;--muted:#aab2c5;--line:#30384b;--accent:#a98cff;--danger:#ff8b80;--ok:#70d89b}}*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:15px/1.55 ui-sans-serif,system-ui,-apple-system,Segoe UI,sans-serif}.wrap{max-width:1180px;margin:0 auto;padding:36px 20px 56px}.eyebrow{color:var(--accent);font-size:12px;font-weight:800;letter-spacing:.14em}h1{font-size:clamp(30px,5vw,52px);line-height:1.05;margin:8px 0 12px}.lead{max-width:760px;color:var(--muted);margin:0}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(145px,1fr));gap:14px;margin:28px 0}.card,.panel{background:var(--panel);border:1px solid var(--line);border-radius:16px;box-shadow:0 12px 32px #18213d0d}.card{padding:18px}.card span{display:block;color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.08em}.card strong{display:block;font-size:30px;margin-top:4px}.panel{padding:22px;overflow:auto}.meta{color:var(--muted);margin:0 0 18px}.result{display:inline-block;padding:5px 10px;border-radius:999px;font-weight:800}.changed{color:var(--danger);border:1px solid currentColor}.identical{color:var(--ok);border:1px solid currentColor}table{border-collapse:collapse;width:100%;min-width:900px}th,td{padding:11px 10px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}th{color:var(--muted);font-size:12px;letter-spacing:.06em;text-transform:uppercase}code{font:12px/1.45 ui-monospace,SFMono-Regular,Consolas,monospace;overflow-wrap:anywhere}.kind{font-weight:700}.footer{margin-top:18px;color:var(--muted);font-size:12px}@media(max-width:650px){.wrap{padding:22px 12px 40px}.panel{padding:14px}}\n",
  )
  out.write_string("</style>\n</head>\n<body>\n<main class=\"wrap\">\n")
  out.write_string(
    "<div class=\"eyebrow\">TRACEVEIL · HAR REGRESSION REPORT</div>\n",
  )
  out.write_string("<h1>Network trace comparison</h1>\n")
  let result_label = if self.is_identical() { "Identical" } else { "Changed" }
  let result_class = if self.is_identical() { "identical" } else { "changed" }
  out.write_string(
    "<p class=\"lead\">Semantic request comparison by method, host, path, status, and timing.</p>\n<div class=\"grid\">\n",
  )
  out.write_string(
    "<div class=\"card\"><span>Baseline</span><strong>\{self.baseline_entries}</strong></div>\n",
  )
  out.write_string(
    "<div class=\"card\"><span>Candidate</span><strong>\{self.candidate_entries}</strong></div>\n",
  )
  out.write_string(
    "<div class=\"card\"><span>Changes</span><strong>\{self.change_count()}</strong></div>\n",
  )
  out.write_string(
    "<div class=\"card\"><span>Result</span><strong class=\"result \{result_class}\">\{result_label}</strong></div>\n",
  )
  out.write_string("</div>\n<section class=\"panel\">\n")
  out.write_string(
    "<p class=\"meta\"><strong>Baseline:</strong> <code>\{html_escape_limited(self.baseline_name, html_source_limit)}</code><br><strong>Candidate:</strong> <code>\{html_escape_limited(self.candidate_name, html_source_limit)}</code></p>\n",
  )
  if self.changes.is_empty() {
    out.write_string(
      "<p>No endpoint, status, or significant duration changes were found.</p>\n",
    )
  } else {
    out.write_string(
      "<p class=\"meta\">Showing \{displayed} of \{self.changes.length()} changes. Maximum rendered rows: \{comparison_hard_change_limit}.</p>\n",
    )
    out.write_string(
      "<table><thead><tr><th>Change</th><th>Method</th><th>Host</th><th>Path</th><th>Status</th><th>Time</th></tr></thead><tbody>\n",
    )
    let mut shown = 0
    for change in self.changes {
      if shown >= limit {
        break
      }
      out.write_string("<tr><td class=\"kind\">")
      out.write_string(html_escape_limited(change.kind.to_string(), 80))
      out.write_string("</td><td><code>")
      out.write_string(html_escape_limited(change.http_method, 20))
      out.write_string("</code></td><td><code>")
      out.write_string(html_escape_limited(change.host, html_path_limit))
      out.write_string("</code></td><td><code>")
      out.write_string(html_escape_limited(change.path, html_replacement_limit))
      out.write_string("</code></td><td>")
      out.write_string(
        html_escape_limited(
          format_optional_int(change.baseline_status) +
          " → " +
          format_optional_int(change.candidate_status),
          80,
        ),
      )
      out.write_string("</td><td>")
      out.write_string(
        html_escape_limited(
          format_optional_double(change.baseline_time) +
          " → " +
          format_optional_double(change.candidate_time),
          80,
        ),
      )
      out.write_string("</td></tr>\n")
      shown += 1
    }
    out.write_string("</tbody></table>\n")
    if displayed < self.changes.length() {
      out.write_string(
        "<p class=\"meta\">Additional changes are omitted to keep this report bounded. Use JSON output for the complete result.</p>\n",
      )
    }
  }
  out.write_string("</section>\n")
  out.write_string(
    "<p class=\"footer\">Generated by TraceVeil 0.13.1. Query parameters and header values are excluded from this report.</p>\n",
  )
  out.write_string("</main>\n</body>\n</html>\n")
  out.to_string()
}
