///|
fn help_text() -> String {
  "TraceVeil - make browser HAR traces safe to share\n\n" +
  "Usage:\n" +
  "  traceveil audit <input.har> [--config <rules.json>]\n" +
  "                           [--format text|json|html|sarif]\n" +
  "                           [--max-findings <0-250>] [--report <path>]\n" +
  "                           [--page <id> | --entry <index>]\n" +
  "                           [--strict | --fail-on none|high|medium|low|any]\n" +
  "                           [--key-env <ENV_VAR>]\n" +
  "                           [--baseline <file.json>] [--write-baseline <file.json>]\n" +
  "  traceveil redact <input.har> --out <safe.har> [--report <path.md>]\n" +
  "                          [--config <rules.json>] [--body redact|drop|keep]\n" +
  "                          [--page <id> | --entry <index>] [--receipt <path.json>]\n" +
  "                          [--key-env <ENV_VAR>]\n" +
  "  traceveil verify <safe.har> [--config <rules.json>]\n" +
  "                          [--format text|json|sarif] [--report <path>]\n" +
  "                          [--page <id> | --entry <index>]\n" +
  "  traceveil compare <baseline.har> <candidate.har>\n" +
  "                          [--format text|json|html]\n" +
  "                          [--max-changes <0-250>] [--report <path>] [--strict]\n" +
  "  traceveil bundle <input-dir> --out-dir <dir> [--config <rules.json>]\n" +
  "                          [--body redact|drop|keep] [--key-env <ENV_VAR>]\n" +
  "  traceveil demo --out-dir <dir>\n" +
  "  traceveil --help\n" +
  "  traceveil --version\n\n" +
  "Body policies:\n" +
  "  redact  Keep document shape and remove sensitive fields (default)\n" +
  "  drop    Replace request/response bodies with a redaction marker\n" +
  "  keep    Keep body text, but still sanitize explicit credential fields\n\n" +
  "Keyed fingerprints:\n" +
  "  --key-env NAME  Read an HMAC-SHA256 key (16+ characters) from an environment variable\n\n" +
  "Baselines:\n" +
  "  --write-baseline PATH  Save accepted finding fingerprints from an audit\n" +
  "  --baseline PATH        Suppress accepted findings and gate only on new findings\n\n" +
  "Demo:\n" +
  "  demo    Write a deterministic end-to-end privacy workflow showcase\n\n" +
  "Exit behavior:\n" +
  "  audit --strict exits with an error when findings are present.\n"
}

///|
struct Cli {
  command : String
  input : String
  comparison_input : String?
  mut output : String?
  mut report_path : String?
  mut receipt_path : String?
  mut config_path : String?
  mut key_env : String?
  mut baseline_path : String?
  mut write_baseline_path : String?
  mut body_policy : @traceveil.BodyPolicy
  mut body_explicit : Bool
  mut audit_format : AuditFormat
  mut max_findings : Int32
  mut max_findings_set : Bool
  mut max_changes : Int32
  mut max_changes_set : Bool
  mut page_id : String?
  mut entry_index : Int32?
  mut strict : Bool
  mut fail_on : FailOn
  mut fail_on_set : Bool
}

///|
priv struct BundleCli {
  input_dir : String
  output_dir : String
  config_path : String?
  key_env : String?
  body_policy : @traceveil.BodyPolicy
  body_explicit : Bool
}

///|
priv struct BundleItem {
  input_name : String
  safe_name : String
  report_name : String
  receipt_name : String
  sarif_name : String
  source_sha256 : String
  output_sha256 : String
  entries : Int32
  findings : Int32
  high : Int32
  medium : Int32
  low : Int32
  sanitized_har : String
  report : String
  receipt : String
  sarif : String
}

///|
enum AuditFormat {
  Text
  Json
  Html
  Sarif
}

///|
enum FailOn {
  Never
  Any
  High
  Medium
  Low
}

///|
fn parse_body_policy(value : String) -> @traceveil.BodyPolicy raise {
  match value {
    "redact" => @traceveil.Redact
    "drop" => @traceveil.Drop
    "keep" => @traceveil.Keep
    _ => fail("Unknown body policy: \{value}")
  }
}

///|
fn parse_audit_format(value : String) -> AuditFormat raise {
  match value {
    "text" => Text
    "json" => Json
    "html" => Html
    "sarif" => Sarif
    _ => fail("Unknown audit format: \{value}")
  }
}

///|
fn parse_fail_on(value : String) -> FailOn raise {
  match value {
    "none" => Never
    "any" => Any
    "high" => High
    "medium" => Medium
    "low" => Low
    _ => fail("Unknown --fail-on value: \{value}")
  }
}

///|
fn fail_on_name(value : FailOn) -> String {
  match value {
    Never => "none"
    Any => "any"
    High => "high"
    Medium => "medium"
    Low => "low"
  }
}

///|
fn parse_max_findings(value : String) -> Int32 raise {
  if value.is_empty() {
    fail("--max-findings requires a non-negative integer")
  }
  let mut result = 0
  for char in value {
    if char < '0' || char > '9' {
      fail("--max-findings must be an integer between 0 and 250")
    }
    result = result * 10 + (char.to_int() - '0'.to_int())
    if result > 250 {
      fail("--max-findings must be between 0 and 250")
    }
  }
  result
}

///|
fn parse_entry_index(value : String) -> Int32 raise {
  if value.is_empty() {
    fail("--entry requires a non-negative integer")
  }
  let mut result = 0
  for char in value {
    if char < '0' || char > '9' {
      fail("--entry must be a non-negative integer")
    }
    result = result * 10 + (char.to_int() - '0'.to_int())
    if result > 1_000_000 {
      fail("--entry index is too large")
    }
  }
  result
}

///|
fn parse_max_changes(value : String) -> Int32 raise {
  if value.is_empty() {
    fail("--max-changes requires a non-negative integer")
  }
  let mut result = 0
  for char in value {
    if char < '0' || char > '9' {
      fail("--max-changes must be an integer between 0 and 250")
    }
    result = result * 10 + (char.to_int() - '0'.to_int())
    if result > 250 {
      fail("--max-changes must be between 0 and 250")
    }
  }
  result
}

///|
fn parse_cli(args : Array[String]) -> Cli raise {
  if args.length() < 2 {
    fail(help_text())
  }
  let command = args[0]
  let input = args[1]
  let comparison_input = if command == "compare" {
    if args.length() < 3 {
      fail("compare requires <baseline.har> and <candidate.har>")
    }
    Some(args[2])
  } else {
    None
  }
  let cli = {
    command,
    input,
    comparison_input,
    output: None,
    report_path: None,
    receipt_path: None,
    config_path: None,
    key_env: None,
    baseline_path: None,
    write_baseline_path: None,
    body_policy: @traceveil.Redact,
    body_explicit: false,
    audit_format: Text,
    max_findings: 100,
    max_findings_set: false,
    max_changes: 100,
    max_changes_set: false,
    page_id: None,
    entry_index: None,
    strict: false,
    fail_on: Never,
    fail_on_set: false,
  }
  let mut index = if command == "compare" { 3 } else { 2 }
  while index < args.length() {
    match args[index] {
      "--out" | "-o" => {
        if index + 1 >= args.length() {
          fail("Missing path after \{args[index]}")
        }
        cli.output = Some(args[index + 1])
        index += 2
      }
      "--report" => {
        if index + 1 >= args.length() {
          fail("Missing path after --report")
        }
        cli.report_path = Some(args[index + 1])
        index += 2
      }
      "--receipt" => {
        if index + 1 >= args.length() {
          fail("Missing path after --receipt")
        }
        cli.receipt_path = Some(args[index + 1])
        index += 2
      }
      "--config" => {
        if index + 1 >= args.length() {
          fail("Missing path after --config")
        }
        cli.config_path = Some(args[index + 1])
        index += 2
      }
      "--key-env" => {
        if index + 1 >= args.length() {
          fail("Missing environment variable name after --key-env")
        }
        if args[index + 1].is_empty() {
          fail("--key-env requires a non-empty environment variable name")
        }
        cli.key_env = Some(args[index + 1])
        index += 2
      }
      "--baseline" => {
        if index + 1 >= args.length() {
          fail("Missing path after --baseline")
        }
        cli.baseline_path = Some(args[index + 1])
        index += 2
      }
      "--write-baseline" => {
        if index + 1 >= args.length() {
          fail("Missing path after --write-baseline")
        }
        cli.write_baseline_path = Some(args[index + 1])
        index += 2
      }
      "--body" => {
        if index + 1 >= args.length() {
          fail("Missing value after --body")
        }
        cli.body_policy = parse_body_policy(args[index + 1])
        cli.body_explicit = true
        index += 2
      }
      "--format" => {
        if index + 1 >= args.length() {
          fail("Missing value after --format")
        }
        cli.audit_format = parse_audit_format(args[index + 1])
        index += 2
      }
      "--json" => {
        cli.audit_format = Json
        index += 1
      }
      "--max-findings" => {
        if index + 1 >= args.length() {
          fail("Missing value after --max-findings")
        }
        cli.max_findings = parse_max_findings(args[index + 1])
        cli.max_findings_set = true
        index += 2
      }
      "--max-changes" => {
        if index + 1 >= args.length() {
          fail("Missing value after --max-changes")
        }
        cli.max_changes = parse_max_changes(args[index + 1])
        cli.max_changes_set = true
        index += 2
      }
      "--page" => {
        if index + 1 >= args.length() {
          fail("Missing id after --page")
        }
        if args[index + 1].is_empty() {
          fail("--page requires a non-empty page id")
        }
        cli.page_id = Some(args[index + 1])
        index += 2
      }
      "--entry" => {
        if index + 1 >= args.length() {
          fail("Missing index after --entry")
        }
        cli.entry_index = Some(parse_entry_index(args[index + 1]))
        index += 2
      }
      "--strict" => {
        cli.strict = true
        index += 1
      }
      "--fail-on" => {
        if index + 1 >= args.length() {
          fail("Missing severity after --fail-on")
        }
        cli.fail_on = parse_fail_on(args[index + 1])
        cli.fail_on_set = true
        index += 2
      }
      unknown => fail("Unknown option: \{unknown}\n\n\{help_text()}")
    }
  }
  match command {
    "audit" => ()
    "verify" =>
      match cli.audit_format {
        Html => fail("HTML format is not available for the verify command")
        Text | Json | Sarif => ()
      }
    "redact" =>
      match cli.audit_format {
        Json => fail("JSON format is not available for the redact command")
        Html => fail("HTML format is not available for the redact command")
        Sarif => fail("SARIF format is not available for the redact command")
        Text => ()
      }
    "compare" =>
      match cli.audit_format {
        Text | Json | Html => ()
        Sarif => fail("SARIF format is not available for the compare command")
      }
    _ => ()
  }
  if cli.max_findings_set {
    match command {
      "audit" =>
        match cli.audit_format {
          Html => ()
          _ => fail("--max-findings is only available with --format html")
        }
      _ => fail("--max-findings is only available for HTML audit output")
    }
  }
  if cli.max_changes_set {
    match command {
      "compare" =>
        match cli.audit_format {
          Html => ()
          _ =>
            fail("--max-changes is only available with compare --format html")
        }
      _ => fail("--max-changes is only available for HTML comparisons")
    }
  }
  match (cli.page_id, cli.entry_index) {
    (Some(_), Some(_)) => fail("--page and --entry cannot be used together")
    _ => ()
  }
  if command == "compare" {
    match cli.config_path {
      Some(_) => fail("--config is not used by the compare command")
      None => ()
    }
    if cli.body_explicit {
      fail("--body is not used by the compare command")
    }
    match cli.output {
      Some(_) => fail("--out is not used by the compare command")
      None => ()
    }
    match (cli.page_id, cli.entry_index) {
      (Some(_), _) | (_, Some(_)) =>
        fail("--page and --entry are not used by the compare command")
      (None, None) => ()
    }
  }
  match cli.receipt_path {
    Some(_) =>
      if command != "redact" {
        fail("--receipt is only available for the redact command")
      }
    None => ()
  }
  match cli.key_env {
    Some(_) =>
      match command {
        "audit" | "redact" => ()
        _ => fail("--key-env is only available for audit and redact")
      }
    None => ()
  }
  if cli.fail_on_set {
    if command != "audit" {
      fail("--fail-on is only available for the audit command")
    }
    if cli.strict {
      fail("--strict and --fail-on cannot be used together")
    }
  }
  match cli.baseline_path {
    Some(_) => {
      if command != "audit" {
        fail("--baseline is only available for the audit command")
      }
      match cli.audit_format {
        Json | Sarif => ()
        _ => fail("--baseline requires --format json or --format sarif")
      }
    }
    None => ()
  }
  match cli.write_baseline_path {
    Some(_) =>
      if command != "audit" {
        fail("--write-baseline is only available for the audit command")
      }
    None => ()
  }
  cli
}

///|
fn read_text(path : String, label : String) -> String {
  @fs.read_file_to_string(path) catch {
    _ => abort("Unable to read \{label}: \{path}")
  }
}

///|
fn read_input(path : String) -> String {
  read_text(path, "input HAR")
}

///|
fn write_text(path : String, content : String, label : String) -> Unit {
  @fs.write_string_to_file(path, content) catch {
    _ => abort("Unable to write \{label}: \{path}")
  }
}

///|
fn sha256_text(value : String) -> String {
  @crypto.bytes_to_hex_string(@crypto.sha256(@utf8.encode(value)))
}

///|
fn join_output_path(directory : String, name : String) -> String {
  if directory.has_suffix("/") || directory.has_suffix("\\") {
    directory + name
  } else {
    directory + "/" + name
  }
}

///|
fn demo_artifact_record(name : String, role : String, content : String) -> Json {
  let record = Map([])
  record.set("name", Json::string(name))
  record.set("role", Json::string(role))
  record.set("sha256", Json::string(sha256_text(content)))
  Json::object(record)
}

///|
fn demo_input_record(name : String, content : String) -> Json {
  let record = Map([])
  record.set("name", Json::string(name))
  record.set("sha256", Json::string(sha256_text(content)))
  Json::object(record)
}

///|
fn demo_manifest_json(
  sample_source : String,
  baseline_source : String,
  candidate_source : String,
  result : @traceveil.RedactionResult,
  comparison_entries : Int32,
  comparison_changes : Int32,
  baseline_fingerprints : Int32,
  artifacts : Array[Json],
) -> String {
  let inputs = [
    demo_input_record("examples/sample.har", sample_source),
    demo_input_record("examples/compare-baseline.har", baseline_source),
    demo_input_record("examples/compare-candidate.har", candidate_source),
  ]
  let tool = Map([])
  tool.set("name", Json::string("TraceVeil"))
  tool.set("version", Json::string("0.15.0"))
  let summary = Map([])
  summary.set("entries", Json::number(result.entry_count().to_double()))
  summary.set("findings", Json::number(result.redaction_count().to_double()))
  summary.set("verified", Json::boolean(true))
  summary.set("marker_mode", Json::string(result.marker_mode().to_string()))
  summary.set(
    "baseline_fingerprints",
    Json::number(baseline_fingerprints.to_double()),
  )
  summary.set(
    "comparison_entries",
    Json::number(comparison_entries.to_double()),
  )
  summary.set(
    "comparison_changes",
    Json::number(comparison_changes.to_double()),
  )
  summary.set("artifacts", Json::number(artifacts.length().to_double()))
  let root = Map([])
  root.set("schema_version", Json::number(1.0))
  root.set("tool", Json::object(tool))
  root.set("inputs", Json::array(inputs))
  root.set("summary", Json::object(summary))
  root.set("artifacts", Json::array(artifacts))
  Json::object(root).stringify(indent=2)
}

///|
fn parse_demo_out_dir(args : Array[String]) -> String raise {
  let mut output_dir : String? = None
  let mut index = 1
  while index < args.length() {
    match args[index] {
      "--out-dir" | "-o" => {
        if index + 1 >= args.length() {
          fail("Missing directory after \{args[index]}")
        }
        if args[index + 1].is_empty() {
          fail("--out-dir requires a non-empty directory")
        }
        output_dir = Some(args[index + 1])
        index += 2
      }
      unknown => fail("Unknown demo option: \{unknown}\n\n\{help_text()}")
    }
  }
  match output_dir {
    Some(path) => path
    None => fail("demo requires --out-dir <dir>")
  }
}

///|
fn parse_bundle_cli(args : Array[String]) -> BundleCli raise {
  if args.length() < 2 {
    fail("bundle requires <input-dir>")
  }
  let input_dir = args[1]
  let mut output_dir : String? = None
  let mut config_path : String? = None
  let mut key_env : String? = None
  let mut body_policy = @traceveil.Redact
  let mut body_explicit = false
  let mut index = 2
  while index < args.length() {
    match args[index] {
      "--out-dir" | "-o" => {
        if index + 1 >= args.length() {
          fail("Missing directory after \{args[index]}")
        }
        if args[index + 1].is_empty() {
          fail("--out-dir requires a non-empty directory")
        }
        output_dir = Some(args[index + 1])
        index += 2
      }
      "--config" => {
        if index + 1 >= args.length() {
          fail("Missing path after --config")
        }
        config_path = Some(args[index + 1])
        index += 2
      }
      "--key-env" => {
        if index + 1 >= args.length() {
          fail("Missing environment variable name after --key-env")
        }
        if args[index + 1].is_empty() {
          fail("--key-env requires a non-empty environment variable name")
        }
        key_env = Some(args[index + 1])
        index += 2
      }
      "--body" => {
        if index + 1 >= args.length() {
          fail("Missing value after --body")
        }
        body_policy = parse_body_policy(args[index + 1])
        body_explicit = true
        index += 2
      }
      unknown => fail("Unknown bundle option: \{unknown}\n\n\{help_text()}")
    }
  }
  let output_dir = match output_dir {
    Some(path) => path
    None => fail("bundle requires --out-dir <dir>")
  }
  { input_dir, output_dir, config_path, key_env, body_policy, body_explicit, }
}

///|
fn load_rules_config(config_path : String?) -> @traceveil.RuleConfig {
  match config_path {
    None => @traceveil.RuleConfig::empty()
    Some(path) => {
      let config_source = read_text(path, "rule config")
      @traceveil.parse_rule_config(config_source) catch {
        _ => abort("Invalid TraceVeil rule config: \{path}")
      }
    }
  }
}

///|
fn load_marker_key(key_env : String?) -> String? {
  match key_env {
    Some(name) =>
      match @env.get_env_var(name) {
        Some(value) =>
          if value.length() < 16 {
            abort(
              "Environment variable \{name} must contain at least 16 characters",
            )
          } else {
            Some(value)
          }
        None => abort("Environment variable \{name} is not set")
      }
    None => None
  }
}

///|
fn build_redaction_options(
  rules : @traceveil.RuleConfig,
  body_policy : @traceveil.BodyPolicy,
  body_explicit : Bool,
  marker_key : String?,
) -> @traceveil.RedactionOptions {
  let mut options = @traceveil.RedactionOptions::from_rules(rules)
  if body_explicit {
    options = options.with_body_policy(body_policy)
  }
  match marker_key {
    Some(key) => options = options.with_marker_key(key)
    None => ()
  }
  options
}

///|
fn list_bundle_har_files(directory : String) -> Array[String] {
  if !@fs.path_exists(directory) {
    abort("Bundle input directory does not exist: \{directory}")
  }
  let is_directory = @fs.is_dir(directory) catch {
    _ => abort("Unable to inspect bundle input directory: \{directory}")
  }
  if !is_directory {
    abort("Bundle input path is not a directory: \{directory}")
  }
  let entries = @fs.read_dir(directory) catch {
    _ => abort("Unable to read bundle input directory: \{directory}")
  }
  let files = Array()
  for entry in entries {
    let name = entry
    if name.length() > 4 && name.has_suffix(".har") {
      let path = join_output_path(directory, name)
      let is_file = @fs.is_file(path) catch { _ => false }
      if is_file {
        files.push(name)
      }
    }
  }
  files.sort()
  if files.is_empty() {
    abort("Bundle input directory contains no .har files: \{directory}")
  }
  files
}

///|
fn bundle_item_json(item : BundleItem) -> Json {
  let record = Map([])
  record.set("input", Json::string(item.input_name))
  record.set("safe_har", Json::string(item.safe_name))
  record.set("report", Json::string(item.report_name))
  record.set("receipt", Json::string(item.receipt_name))
  record.set("sarif", Json::string(item.sarif_name))
  record.set("source_sha256", Json::string(item.source_sha256))
  record.set("output_sha256", Json::string(item.output_sha256))
  record.set("entries", Json::number(item.entries.to_double()))
  record.set("findings", Json::number(item.findings.to_double()))
  record.set("high", Json::number(item.high.to_double()))
  record.set("medium", Json::number(item.medium.to_double()))
  record.set("low", Json::number(item.low.to_double()))
  record.set("verified", Json::boolean(true))
  Json::object(record)
}

///|
fn bundle_manifest_json(
  items : Array[BundleItem],
  entries : Int32,
  findings : Int32,
  high : Int32,
  medium : Int32,
  low : Int32,
  marker_mode : @traceveil.MarkerMode,
) -> String {
  let files = Array()
  for item in items {
    files.push(bundle_item_json(item))
  }
  let tool = Map([])
  tool.set("name", Json::string("TraceVeil"))
  tool.set("version", Json::string("0.15.0"))
  let summary = Map([])
  summary.set("files", Json::number(items.length().to_double()))
  summary.set("entries", Json::number(entries.to_double()))
  summary.set("findings", Json::number(findings.to_double()))
  summary.set("high", Json::number(high.to_double()))
  summary.set("medium", Json::number(medium.to_double()))
  summary.set("low", Json::number(low.to_double()))
  summary.set("verified", Json::boolean(true))
  summary.set("marker_mode", Json::string(marker_mode.to_string()))
  let root = Map([])
  root.set("schema_version", Json::number(1.0))
  root.set("tool", Json::object(tool))
  root.set("summary", Json::object(summary))
  root.set("files", Json::array(files))
  Json::object(root).stringify(indent=2)
}

///|
fn process_bundle(cli : BundleCli) -> Unit {
  let input_files = list_bundle_har_files(cli.input_dir)
  let rules = load_rules_config(cli.config_path)
  let marker_key = load_marker_key(cli.key_env)
  let options = build_redaction_options(
    rules,
    cli.body_policy,
    cli.body_explicit,
    marker_key,
  )
  let marker_mode = match marker_key {
    Some(_) => @traceveil.Hmac
    None => @traceveil.Standard
  }
  let items = Array()
  let mut total_entries = 0
  let mut total_findings = 0
  let mut total_high = 0
  let mut total_medium = 0
  let mut total_low = 0
  for name in input_files {
    let input_name = join_output_path(cli.input_dir, name)
    let source = read_text(input_name, "bundle input HAR")
    let stem = name[:name.length() - 4].to_owned()
    let safe_name = stem + ".safe.har"
    let report_name = stem + ".report.md"
    let receipt_name = stem + ".receipt.json"
    let sarif_name = stem + ".audit.sarif"
    let result = @traceveil.sanitize_har(
      source,
      source_name=input_name,
      options~,
    ) catch {
      Failure(message) => abort(message)
      _ => abort("Unable to sanitize bundle HAR: \{input_name}")
    }
    let verification = @traceveil.verify_har(
      result.sanitized_har(),
      source_name=safe_name,
      options~,
    ) catch {
      Failure(message) => abort(message)
      _ => abort("Unable to verify bundle HAR: \{input_name}")
    }
    if !verification.is_clean() {
      abort("Bundle verification found residual values in: \{input_name}")
    }
    let safe_har = result.sanitized_har()
    let item = {
      input_name: name,
      safe_name,
      report_name,
      receipt_name,
      sarif_name,
      source_sha256: result.source_sha256(),
      output_sha256: sha256_text(safe_har),
      entries: result.entry_count(),
      findings: result.redaction_count(),
      high: result.high_finding_count(),
      medium: result.medium_finding_count(),
      low: result.low_finding_count(),
      sanitized_har: safe_har,
      report: result.report(),
      receipt: result.receipt_json(output_name=safe_name, verified=true),
      sarif: result.sarif_json(),
    }
    total_entries += item.entries
    total_findings += item.findings
    total_high += item.high
    total_medium += item.medium
    total_low += item.low
    items.push(item)
  }
  let manifest = bundle_manifest_json(
    items, total_entries, total_findings, total_high, total_medium, total_low, marker_mode,
  )
  ensure_output_directory(cli.output_dir)
  for item in items {
    write_text(
      join_output_path(cli.output_dir, item.safe_name),
      item.sanitized_har,
      "bundle sanitized HAR",
    )
    write_text(
      join_output_path(cli.output_dir, item.report_name),
      item.report,
      "bundle privacy report",
    )
    write_text(
      join_output_path(cli.output_dir, item.receipt_name),
      item.receipt,
      "bundle receipt",
    )
    write_text(
      join_output_path(cli.output_dir, item.sarif_name),
      item.sarif,
      "bundle SARIF report",
    )
  }
  let manifest_path = join_output_path(cli.output_dir, "bundle.manifest.json")
  write_text(manifest_path, manifest, "bundle manifest")
  println("TraceVeil bundle written to \{cli.output_dir}")
  println(
    "Bundled \{items.length()} HAR file(s), \{total_entries} entry/entries and \{total_findings} finding(s).",
  )
  println("Manifest: \{manifest_path}")
}

///|
fn ensure_output_directory(path : String) -> Unit {
  if @fs.path_exists(path) {
    let is_directory = @fs.is_dir(path) catch {
      _ => abort("Unable to inspect demo output directory: \{path}")
    }
    if !is_directory {
      abort("Demo output path is not a directory: \{path}")
    }
  } else {
    @fs.create_dir(path) catch {
      _ => abort("Unable to create demo output directory: \{path}")
    }
  }
}

///|
fn process_demo(output_dir : String) -> Unit {
  let sample_source = read_text("examples/sample.har", "demo sample HAR")
  let baseline_source = read_text(
    "examples/compare-baseline.har", "demo baseline HAR",
  )
  let candidate_source = read_text(
    "examples/compare-candidate.har", "demo candidate HAR",
  )
  let result = @traceveil.sanitize_har(
    sample_source,
    source_name="examples/sample.har",
  ) catch {
    Failure(message) => abort(message)
    _ => abort("Unable to sanitize the demo HAR")
  }
  let verification = @traceveil.verify_har(
    result.sanitized_har(),
    source_name="sample.safe.har",
  ) catch {
    Failure(message) => abort(message)
    _ => abort("Unable to verify the demo HAR")
  }
  if !verification.is_clean() {
    abort("Demo verification found residual sensitive values")
  }
  let comparison = @traceveil.compare_har(
    baseline_source,
    candidate_source,
    baseline_name="examples/compare-baseline.har",
    candidate_name="examples/compare-candidate.har",
  ) catch {
    Failure(message) => abort(message)
    _ => abort("Unable to compare demo HAR files")
  }
  let safe_har = result.sanitized_har()
  let report = result.report()
  let receipt = result.receipt_json(
    output_name="sample.safe.har",
    verified=true,
  )
  let audit_json = result.audit_json()
  let audit_sarif = result.sarif_json()
  let audit_baseline = @traceveil.AuditBaseline::from_result(result)
  let baseline_json = audit_baseline.json()
  let baselined_sarif = result.sarif_json_with_baseline(audit_baseline)
  let verification_sarif = verification.sarif_json()
  let comparison_json = comparison.json()
  let comparison_html = comparison.html(max_changes=4)
  let artifacts = [
    demo_artifact_record("sample.safe.har", "sanitized-har", safe_har),
    demo_artifact_record("sample.report.md", "privacy-report", report),
    demo_artifact_record("sample.receipt.json", "receipt", receipt),
    demo_artifact_record("sample.audit.json", "audit-json", audit_json),
    demo_artifact_record("sample.audit.sarif", "audit-sarif", audit_sarif),
    demo_artifact_record(
      "sample.baseline.json", "audit-baseline", baseline_json,
    ),
    demo_artifact_record(
      "sample.baseline.sarif", "baselined-audit-sarif", baselined_sarif,
    ),
    demo_artifact_record(
      "sample.verification.sarif", "verification-sarif", verification_sarif,
    ),
    demo_artifact_record(
      "compare.report.json", "comparison-json", comparison_json,
    ),
    demo_artifact_record(
      "compare.report.html", "comparison-html", comparison_html,
    ),
  ]
  let manifest = demo_manifest_json(
    sample_source,
    baseline_source,
    candidate_source,
    result,
    comparison.baseline_entries(),
    comparison.change_count(),
    audit_baseline.count(),
    artifacts,
  )
  ensure_output_directory(output_dir)
  write_text(
    join_output_path(output_dir, "sample.safe.har"),
    safe_har,
    "demo sanitized HAR",
  )
  write_text(
    join_output_path(output_dir, "sample.report.md"),
    report,
    "demo report",
  )
  write_text(
    join_output_path(output_dir, "sample.receipt.json"),
    receipt,
    "demo receipt",
  )
  write_text(
    join_output_path(output_dir, "sample.audit.json"),
    audit_json,
    "demo audit JSON",
  )
  write_text(
    join_output_path(output_dir, "sample.audit.sarif"),
    audit_sarif,
    "demo audit SARIF",
  )
  write_text(
    join_output_path(output_dir, "sample.baseline.json"),
    baseline_json,
    "demo audit baseline",
  )
  write_text(
    join_output_path(output_dir, "sample.baseline.sarif"),
    baselined_sarif,
    "demo baselined audit SARIF",
  )
  write_text(
    join_output_path(output_dir, "sample.verification.sarif"),
    verification_sarif,
    "demo verification SARIF",
  )
  write_text(
    join_output_path(output_dir, "compare.report.json"),
    comparison_json,
    "demo comparison JSON",
  )
  write_text(
    join_output_path(output_dir, "compare.report.html"),
    comparison_html,
    "demo comparison HTML",
  )
  write_text(
    join_output_path(output_dir, "demo.manifest.json"),
    manifest,
    "demo manifest",
  )
  println("TraceVeil demo written to \{output_dir}")
  println(
    "Verified \{result.entry_count()} entry with \{result.redaction_count()} findings; comparison changes: \{comparison.change_count()}.",
  )
  println("Manifest: \{join_output_path(output_dir, "demo.manifest.json")}")
}

///|
fn process_compare(cli : Cli) -> Unit {
  let candidate_path = match cli.comparison_input {
    Some(path) => path
    None => abort("compare requires <baseline.har> and <candidate.har>")
  }
  let baseline_source = read_text(cli.input, "baseline HAR")
  let candidate_source = read_text(candidate_path, "candidate HAR")
  let comparison = @traceveil.compare_har(
    baseline_source,
    candidate_source,
    baseline_name=cli.input,
    candidate_name=candidate_path,
  ) catch {
    Failure(message) => abort(message)
    _ => abort("Unable to compare the HAR inputs")
  }
  match cli.audit_format {
    Json => {
      let output = comparison.json()
      match cli.report_path {
        Some(path) => {
          write_text(path, output, "JSON comparison report")
          println("TraceVeil JSON comparison report written to \{path}")
        }
        None => println(output)
      }
    }
    Text => {
      match cli.report_path {
        Some(path) => {
          write_text(path, comparison.report(), "comparison report")
          println("TraceVeil comparison report written to \{path}")
        }
        None => println(comparison.report())
      }
      println(
        "Compared \{comparison.baseline_entries()} baseline entries with \{comparison.candidate_entries()} candidate entries; changes: \{comparison.change_count()}.",
      )
    }
    Html => {
      let output = comparison.html(max_changes=cli.max_changes)
      match cli.report_path {
        Some(path) => {
          write_text(path, output, "HTML comparison report")
          println("TraceVeil HTML comparison report written to \{path}")
        }
        None => println(output)
      }
    }
    Sarif => abort("SARIF format is not available for the compare command")
  }
  if cli.strict && !comparison.is_identical() {
    abort("Strict comparison failed: trace behavior changed")
  }
}

///|
fn process(cli : Cli) -> Unit {
  if cli.command == "compare" {
    process_compare(cli)
    return
  }
  let source = read_input(cli.input)
  let marker_key = load_marker_key(cli.key_env)
  let rules = load_rules_config(cli.config_path)
  let options = build_redaction_options(
    rules,
    cli.body_policy,
    cli.body_explicit,
    marker_key,
  )
  let selection = match (cli.page_id, cli.entry_index) {
    (Some(page_id), None) => @traceveil.TraceSelection::page(page_id)
    (None, Some(entry_index)) => @traceveil.TraceSelection::entry(entry_index)
    (None, None) => @traceveil.TraceSelection::All
    _ => abort("--page and --entry cannot be used together")
  }
  let result = try {
    if cli.command == "verify" {
      @traceveil.verify_har(source, source_name=cli.input, options~, selection~)
    } else {
      @traceveil.sanitize_har(
        source,
        source_name=cli.input,
        options~,
        selection~,
      )
    }
  } catch {
    Failure(message) => abort(message)
    _ => abort("Input is not valid HAR 1.2 JSON: \{cli.input}")
  }
  let baseline = match cli.baseline_path {
    Some(path) => {
      let baseline_source = read_text(path, "audit baseline")
      Some(
        @traceveil.parse_audit_baseline(baseline_source) catch {
          Failure(message) => abort(message)
          _ => abort("Invalid TraceVeil baseline: \{path}")
        },
      )
    }
    None => None
  }
  match cli.command {
    "audit" => {
      match cli.audit_format {
        Json => {
          let output = match baseline {
            Some(baseline) => result.audit_json_with_baseline(baseline)
            None => result.audit_json()
          }
          match cli.report_path {
            Some(path) => {
              write_text(path, output, "JSON audit report")
              println("TraceVeil JSON audit report written to \{path}")
            }
            None => println(output)
          }
        }
        Html => {
          let output = result.audit_html(max_findings=cli.max_findings)
          match cli.report_path {
            Some(path) => {
              write_text(path, output, "HTML audit report")
              println("TraceVeil HTML audit report written to \{path}")
            }
            None => println(output)
          }
        }
        Sarif => {
          let output = match baseline {
            Some(baseline) => result.sarif_json_with_baseline(baseline)
            None => result.sarif_json()
          }
          match cli.report_path {
            Some(path) => {
              write_text(path, output, "SARIF audit report")
              println("TraceVeil SARIF audit report written to \{path}")
            }
            None => println(output)
          }
        }
        Text => {
          match cli.report_path {
            Some(path) => {
              write_text(path, result.report(), "privacy report")
              println("TraceVeil report written to \{path}")
            }
            None => println(result.report())
          }
          println(
            "Checked \{result.entry_count()} HAR entries; found \{result.redaction_count()} sensitive item(s).",
          )
          println("Selection: \{selection.description()}")
        }
      }
      match baseline {
        Some(baseline) => {
          let suppressed = baseline.suppressed_count(result)
          let new_findings = baseline.new_finding_count(result)
          println(
            "Baseline: suppressed \{suppressed}; new findings: \{new_findings}.",
          )
        }
        None => ()
      }
      match cli.write_baseline_path {
        Some(path) => {
          let snapshot = @traceveil.AuditBaseline::from_result(result)
          write_text(path, snapshot.json(), "audit baseline")
          println(
            "Baseline written to \{path} (\{snapshot.count()} fingerprints).",
          )
        }
        None => ()
      }
      let should_fail = if cli.strict {
        match baseline {
          Some(baseline) => baseline.new_finding_count(result) > 0
          None => result.redaction_count() > 0
        }
      } else {
        match cli.fail_on {
          Never => false
          Any =>
            match baseline {
              Some(baseline) => baseline.new_finding_count(result) > 0
              None => result.redaction_count() > 0
            }
          High =>
            match baseline {
              Some(baseline) => baseline.new_at_or_above_count(result, High) > 0
              None => result.at_or_above_count(High) > 0
            }
          Medium =>
            match baseline {
              Some(baseline) =>
                baseline.new_at_or_above_count(result, Medium) > 0
              None => result.at_or_above_count(Medium) > 0
            }
          Low =>
            match baseline {
              Some(baseline) => baseline.new_at_or_above_count(result, Low) > 0
              None => result.at_or_above_count(Low) > 0
            }
        }
      }
      if should_fail {
        if cli.strict {
          abort("Strict audit failed: redaction is required")
        } else {
          abort(
            "Audit failed at --fail-on \{fail_on_name(cli.fail_on)} threshold",
          )
        }
      }
    }
    "verify" => {
      let clean = result.is_clean()
      match cli.audit_format {
        Json => {
          let output = result.audit_json()
          match cli.report_path {
            Some(path) => {
              write_text(path, output, "JSON verification report")
              println("TraceVeil JSON verification report written to \{path}")
            }
            None => println(output)
          }
        }
        Text => {
          let output = result.verification_report()
          match cli.report_path {
            Some(path) => {
              write_text(path, output, "verification report")
              println("TraceVeil verification report written to \{path}")
            }
            None => println(output)
          }
          println(
            "Verified \{result.entry_count()} HAR entries; residual findings: \{result.redaction_count()}.",
          )
          println("Selection: \{selection.description()}")
        }
        Html => ()
        Sarif => {
          let output = result.sarif_json()
          match cli.report_path {
            Some(path) => {
              write_text(path, output, "SARIF verification report")
              println("TraceVeil SARIF verification report written to \{path}")
            }
            None => println(output)
          }
        }
      }
      if !clean {
        abort("TraceVeil verification failed: sensitive values remain")
      }
    }
    "redact" => {
      let output = match cli.output {
        Some(path) => path
        None => abort("redact requires --out <safe.har>")
      }
      let verification = @traceveil.verify_har(
        result.sanitized_har(),
        source_name=output,
        options~,
        selection~,
      ) catch {
        Failure(message) => abort(message)
        _ => abort("Unable to verify sanitized HAR")
      }
      if !verification.is_clean() {
        abort("Redaction produced a HAR that still contains sensitive values")
      }
      write_text(output, result.sanitized_har(), "sanitized HAR")
      let report_path = match cli.report_path {
        Some(path) => path
        None => output + ".report.md"
      }
      write_text(report_path, result.report(), "privacy report")
      println(
        "Sanitized \{result.entry_count()} HAR entries; redacted \{result.redaction_count()} sensitive item(s).",
      )
      println("Fingerprint: \{result.marker_mode()}")
      println("Selection: \{selection.description()}")
      println("HAR: \{output}")
      println("Report: \{report_path}")
      match cli.receipt_path {
        Some(path) => {
          write_text(
            path,
            result.receipt_json(output_name=output, verified=true),
            "redaction receipt",
          )
          println("Receipt: \{path}")
        }
        None => ()
      }
    }
    command => abort("Unknown command: \{command}\n\n\{help_text()}")
  }
}

///|
fn main {
  let all_args = @env.args()
  if all_args.length() == 2 && (all_args[1] == "--help" || all_args[1] == "-h") {
    println(help_text())
    return
  }
  if all_args.length() == 2 && all_args[1] == "--version" {
    println("TraceVeil 0.15.0")
    return
  }
  let args = if all_args.length() > 0 { all_args[1:].to_owned() } else { [] }
  if args.length() > 0 && args[0] == "bundle" {
    let cli = parse_bundle_cli(args) catch {
      Failure(message) => abort(message)
      _ => abort(help_text())
    }
    process_bundle(cli)
    return
  }
  if args.length() > 0 && args[0] == "demo" {
    let output_dir = parse_demo_out_dir(args) catch {
      Failure(message) => abort(message)
      _ => abort(help_text())
    }
    process_demo(output_dir)
    return
  }
  let cli = parse_cli(args) catch {
    Failure(message) => abort(message)
    _ => abort(help_text())
  }
  process(cli)
}
