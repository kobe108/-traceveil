///|
let html_source_limit = 200

///|
let html_path_limit = 240

///|
let html_replacement_limit = 320

///|
let html_default_findings = 100

///|
let html_hard_finding_limit = 250

///|
fn html_escape_limited(value : String, max_chars : Int32) -> String {
  let out = StringBuilder()
  let limit = if max_chars < 0 { 0 } else { max_chars }
  let mut count = 0
  let mut truncated = false
  for char in value {
    if count < limit {
      match char {
        '&' => out.write_string("&amp;")
        '<' => out.write_string("&lt;")
        '>' => out.write_string("&gt;")
        '"' => out.write_string("&quot;")
        '\'' => out.write_string("&#39;")
        '\r' | '\n' | '\t' => out.write_char(' ')
        _ => out.write_char(char)
      }
      count += 1
    } else {
      truncated = true
    }
  }
  if truncated {
    out.write_string("&hellip;")
  }
  out.to_string()
}

///|
fn html_severity_class(severity : Severity) -> String {
  match severity {
    High => "severity-high"
    Medium => "severity-medium"
    Low => "severity-low"
  }
}

///|
/// Render a self-contained HTML audit report.
///
/// The report has no scripts or external assets. It limits displayed findings
/// to 250, defaults to 100, and truncates long source/path/replacement fields.
pub fn RedactionResult::audit_html(
  self : RedactionResult,
  max_findings~ : Int32 = html_default_findings,
) -> String {
  let limit = if max_findings < 0 {
    0
  } else if max_findings > html_hard_finding_limit {
    html_hard_finding_limit
  } else {
    max_findings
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
  out.write_string("<title>TraceVeil HAR privacy audit</title>\n<style>\n")
  out.write_string(
    ":root{color-scheme:light dark;--bg:#f4f6fb;--panel:#fff;--text:#13203a;--muted:#66708a;--line:#dfe4ef;--accent:#6436d8;--high:#b42318;--medium:#9a6700;--low:#176b3a}@media(prefers-color-scheme:dark){:root{--bg:#10131c;--panel:#181d2a;--text:#edf0f7;--muted:#aab2c5;--line:#30384b;--accent:#a98cff;--high:#ff8b80;--medium:#f0c45b;--low:#70d89b}}*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:15px/1.55 ui-sans-serif,system-ui,-apple-system,Segoe UI,sans-serif}.wrap{max-width:1180px;margin:0 auto;padding:36px 20px 56px}.eyebrow{color:var(--accent);font-size:12px;font-weight:800;letter-spacing:.14em}h1{font-size:clamp(30px,5vw,52px);line-height:1.05;margin:8px 0 12px}.lead{max-width:760px;color:var(--muted);margin:0}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:14px;margin:28px 0}.card,.panel{background:var(--panel);border:1px solid var(--line);border-radius:16px;box-shadow:0 12px 32px #18213d0d}.card{padding:18px}.card span{display:block;color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.08em}.card strong{display:block;font-size:30px;margin-top:4px}.status{display:flex;gap:12px;align-items:center;padding:16px 18px;margin:0 0 18px;border-radius:14px;background:color-mix(in srgb,var(--accent) 9%,var(--panel));border:1px solid color-mix(in srgb,var(--accent) 30%,var(--line))}.dot{width:12px;height:12px;border-radius:50%;background:var(--high)}.panel{padding:22px;overflow:auto}.panel h2{margin:0 0 6px}.meta{color:var(--muted);font-size:13px;margin:0 0 18px}table{border-collapse:collapse;width:100%;min-width:840px}th,td{padding:11px 10px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}th{color:var(--muted);font-size:12px;letter-spacing:.06em;text-transform:uppercase}code{font:12px/1.45 ui-monospace,SFMono-Regular,Consolas,monospace;overflow-wrap:anywhere}.badge{display:inline-block;padding:3px 8px;border-radius:999px;font-size:12px;font-weight:800;border:1px solid currentColor}.severity-high{color:var(--high)}.severity-medium{color:var(--medium)}.severity-low{color:var(--low)}.note{margin:16px 0 0;color:var(--muted)}.clean{padding:28px;text-align:center;color:var(--low);font-weight:700}.footer{margin-top:18px;color:var(--muted);font-size:12px}@media(max-width:650px){.wrap{padding:22px 12px 40px}.panel{padding:14px}.card{padding:14px}}\n",
  )
  out.write_string("</style>\n</head>\n<body>\n<main class=\"wrap\">\n")
  out.write_string(
    "<div class=\"eyebrow\">TRACEVEIL · HAR PRIVACY AUDIT</div>\n",
  )
  out.write_string("<h1>Network trace redaction report</h1>\n")
  out.write_string(
    "<p class=\"lead\">A deterministic, best-effort review of credentials and personal identifiers found in the HAR trace.</p>\n",
  )
  out.write_string("<section class=\"grid\" aria-label=\"Audit summary\">\n")
  out.write_string(
    "<div class=\"card\"><span>Entries</span><strong>\{self.entry_count}</strong></div>\n",
  )
  out.write_string(
    "<div class=\"card\"><span>Findings</span><strong>\{self.redaction_count}</strong></div>\n",
  )
  out.write_string(
    "<div class=\"card\"><span>High</span><strong>\{self.high_finding_count()}</strong></div>\n",
  )
  out.write_string(
    "<div class=\"card\"><span>Medium</span><strong>\{self.medium_finding_count()}</strong></div>\n",
  )
  out.write_string(
    "<div class=\"card\"><span>Low</span><strong>\{self.low_finding_count()}</strong></div>\n",
  )
  out.write_string("</section>\n")
  let status_text = if self.is_clean() {
    "No findings"
  } else {
    "Redaction performed"
  }
  let safe_source = html_escape_limited(self.source_name, html_source_limit)
  let safe_selection = html_escape_limited(
    self.selection.description(),
    html_source_limit,
  )
  out.write_string(
    "<div class=\"status\"><span class=\"dot\"></span><div><strong>\{status_text}</strong><br><span>Source: <code>\{safe_source}</code><br>Selection: <code>\{safe_selection}</code></span></div></div>\n",
  )
  out.write_string(
    "<section class=\"panel\" aria-labelledby=\"findings-title\">\n",
  )
  out.write_string("<h2 id=\"findings-title\">Findings</h2>\n")
  if self.findings.is_empty() {
    out.write_string(
      "<p class=\"clean\">No matching credentials or personal identifiers were found by the active rules.</p>\n",
    )
  } else {
    let displayed = if self.findings.length() < limit {
      self.findings.length()
    } else {
      limit
    }
    out.write_string(
      "<p class=\"meta\">Showing \{displayed} of \{self.findings.length()} findings. Maximum rendered rows: \{html_hard_finding_limit}.</p>\n",
    )
    out.write_string(
      "<table><thead><tr><th>#</th><th>Severity</th><th>Category</th><th>HAR path</th><th>Replacement</th></tr></thead><tbody>\n",
    )
    let mut shown = 0
    for finding in self.findings {
      if shown >= limit {
        break
      }
      out.write_string("<tr><td>\{finding.index}</td><td><span class=\"badge ")
      out.write_string(html_severity_class(finding.severity))
      out.write_string("\">\{finding.severity}</span></td><td><code>")
      out.write_string(html_escape_limited(finding.kind.to_string(), 80))
      out.write_string("</code></td><td><code>")
      out.write_string(html_escape_limited(finding.path, html_path_limit))
      out.write_string("</code></td><td><code>")
      out.write_string(
        html_escape_limited(finding.replacement, html_replacement_limit),
      )
      out.write_string("</code></td></tr>\n")
      shown += 1
    }
    out.write_string("</tbody></table>\n")
    if displayed < self.findings.length() {
      out.write_string(
        "<p class=\"note\">Additional findings are omitted to keep this report bounded. Use JSON output for the complete machine-readable result.</p>\n",
      )
    }
  }
  out.write_string("</section>\n")
  out.write_string(
    "<p class=\"footer\">Generated by TraceVeil 0.14.0. This report is not a proof that every secret has been removed. Review the sanitized HAR before sharing it.</p>\n",
  )
  out.write_string("</main>\n</body>\n</html>\n")
  out.to_string()
}
