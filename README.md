# TraceVeil

**Make browser HAR traces safe to share without making them useless.**

TraceVeil is a MoonBit library and native CLI that removes credentials and personal data from HTTP Archive (`.har`) files while preserving request paths, status codes, timings, and other information needed for debugging.

This project is designed for the 2026 MoonBit Hackathon. It focuses on a practical workflow rather than a generic text replacement demo:

1. Audit a HAR file and report where sensitive data appears.
2. Replace values with stable, category-specific markers.
3. Keep the sanitized file HAR-shaped so existing inspection tools can still read it.
4. Produce a Markdown report that is safe to attach to an issue or pull request.

## The problem

HAR files are one of the easiest ways to document browser and API failures, but they can contain:

- `Authorization` and API-key headers
- session cookies
- access tokens in query strings
- passwords and credentials in JSON payloads
- email addresses, IP addresses, and server identifiers

Blindly deleting the whole trace destroys the timing and request information needed to diagnose the problem. TraceVeil sanitizes the sensitive portions while retaining the network structure.

## What it detects

| Area | Examples |
|---|---|
| Authentication | `Authorization`, `Proxy-Authorization`, bearer tokens, auth headers |
| Sessions | request/response cookies and `Set-Cookie` |
| API keys | `api_key`, `x-api-key`, `client_secret`, private-key fields |
| Query credentials | `token`, `access_token`, `password`, `signature`, `jwt` |
| Personal data | email addresses and IPv4 addresses inside text or JSON bodies |
| Infrastructure | `serverIPAddress` |

Header names and harmless request data remain visible. For example:

```text
Before: /orders?access_token=tok_live_123&page=2
After:  /orders?access_token=[REDACTED:query-secret:00142ca6]&page=2
```

By default, the suffix is the first 8 hex characters of SHA-256, so the same input value receives the same marker across runs and toolchain builds. `--key-env` switches to a 16-hex-character HMAC-SHA256 prefix derived from a caller-supplied key. A security-critical tool should not claim that deterministic hashing is cryptographic anonymization, so TraceVeil labels it as redaction rather than anonymity.

## Quick start

Requirements:

- MoonBit 0.1.20260920 or newer
- Native compiler support
- Git (used by the MoonBit package registry)

```bash
moon update
moon build --release
```

Generate the complete reproducible demonstration with one command:

```bash
moon run cmd/main -- demo --out-dir demo-output
```

The demo writes:

- `sample.safe.har` and its Markdown privacy report;
- a verified SHA-256 redaction receipt;
- JSON and SARIF 2.1.0 audit reports;
- a clean SARIF verification report;
- JSON and bounded HTML trace-comparison reports;
- `demo.manifest.json`, which records input digests, output digests, marker mode, and verification summary.

The manifest contains no timestamps or machine-specific absolute paths, so repeated runs on the same commit produce identical artifacts. See the checked-in [demo manifest](examples/demo.manifest.json) and [verification SARIF](examples/sample.verification.sarif).

### Native release archives

The Release workflow builds standalone Linux and Windows archives on every `v*` tag. Each archive contains the native executable, README, license, application document, examples, and `release.json`; a matching `.sha256` file is published alongside it.

Local packaging uses the same scripts as CI:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\package-release.ps1 -Version 1.0.0
```

```bash
sh scripts/package-release.sh 1.0.0 dist
```

The workflow extracts the archive in a clean directory, verifies its checksum and version, and runs `demo` from the packaged standalone binary.

### Process a directory as one bundle

Sanitize all top-level `.har` files in a directory as one deterministic bundle:

```bash
moon run cmd/main -- bundle traces/ \
  --out-dir sanitized/ \
  --config examples/traceveil.rules.json \
  --body drop
```

For every `name.har`, TraceVeil writes:

- `name.safe.har`;
- `name.report.md`;
- `name.receipt.json`;
- `name.audit.sarif`.

The command also writes `bundle.manifest.json` with per-file source/output SHA-256 digests, entry and finding totals, severity counts, verification status, and marker mode. Files are sorted before processing. Every HAR is sanitized and verified in memory before the output directory is created, so an invalid input fails the batch without leaving partial results.

`bundle` accepts the same `--config`, `--body`, and `--key-env` options as single-file redaction.

Audit a trace:

```bash
moon run cmd/main -- audit examples/sample.har
```

Audit with project-specific rules:

```bash
moon run cmd/main -- audit trace.har \
  --config examples/traceveil.rules.json
```

Run the checked-in custom-rule example:

```bash
moon run cmd/main -- audit examples/custom-rules.har \
  --config examples/traceveil.rules.json
```

Create a sanitized trace and report:

```bash
moon run cmd/main -- redact examples/sample.har \
  --out examples/sample.safe.har \
  --report examples/sample.report.md \
  --receipt examples/sample.receipt.json
```

Use a stricter body policy:

```bash
moon run cmd/main -- redact trace.har \
  --out trace.safe.har \
  --body drop
```

Use keyed HMAC fingerprints without putting the key on the command line:

```bash
TRACEVEIL_KEY="$(cat /path/to/key)" \
moon run cmd/main -- redact trace.har \
  --out trace.safe.har \
  --receipt trace.receipt.json \
  --key-env TRACEVEIL_KEY
```

The environment variable must contain at least 16 characters. The key is never included in the HAR, Markdown report, JSON report, SARIF report, receipt, or console output.

Available body policies:

| Policy | Behavior |
|---|---|
| `redact` | Parse JSON bodies, redact sensitive keys and identifiers, and retain structure |
| `drop` | Replace request and response body text with `[REDACTED:body]`; repeated verification treats the marker as already redacted |
| `keep` | Keep harmless body text while redacting explicit credential fields |

Use `audit --strict` in CI when any finding should fail the job.

Use a severity threshold when only important findings should block CI:

```bash
moon run cmd/main -- audit trace.har \
  --format json \
  --fail-on high \
  --report audit.json
```

Supported values are `none`, `low`, `medium`, `high`, and `any`. `--strict` remains equivalent to failing on `any`; it cannot be combined with `--fail-on`.

### Accept known findings with a baseline

Save the current, reviewed findings as a deterministic baseline:

```bash
moon run cmd/main -- audit trace.har \
  --format json \
  --write-baseline trace.baseline.json \
  --report audit.json
```

Later audits can fail only for new findings:

```bash
moon run cmd/main -- audit trace.har \
  --format sarif \
  --baseline trace.baseline.json \
  --strict \
  --report audit.sarif
```

Baseline entries store only the HAR path, category, and safe replacement marker, never original values. A changed value at the same path produces a different marker and is treated as a new finding. `--baseline` requires JSON or SARIF output; both include suppressed and new-finding totals, while SARIF adds standard `suppressions` and `baselineState` fields. `--strict` and `--fail-on` count only unsuppressed findings.

### Select one page or entry

Minimize the result to one HAR page:

```bash
moon run cmd/main -- redact examples/multi-page.har \
  --page page_checkout \
  --out checkout.safe.har
```

Select one zero-based entry:

```bash
moon run cmd/main -- audit examples/multi-page.har \
  --entry 2 \
  --format html \
  --report admin-entry.html
```

`--page` and `--entry` are mutually exclusive. Selection happens before redaction, so unrelated entries and page metadata are removed from the result rather than merely hidden.

See the checked-in [page-selection example](examples/multi-page.page-checkout.safe.har) and [report](examples/multi-page.page-checkout.report.md).

### Verify a sanitized trace

Use `verify` as a final safety gate:

```bash
moon run cmd/main -- verify trace.safe.har
```

Machine-readable verification:

```bash
moon run cmd/main -- verify trace.safe.har \
  --format json \
  --report verification.json
```

The command returns:

- `PASS` and exit code `0` when the active rules find no residuals;
- `FAIL` and a non-zero exit code when sensitive fields remain.

Verification supports the same `--config`, `--page`, and `--entry` options as the other commands. Existing TraceVeil markers are recognized as already redacted, so sanitization and verification are idempotent.

Verification is limited to the active rule set. It cannot prove that unknown or proprietary secret formats are absent.

### Verifiable redaction receipt

Generate a deterministic receipt together with the sanitized HAR:

```bash
moon run cmd/main -- redact trace.har \
  --out trace.safe.har \
  --receipt trace.receipt.json
```

Before writing output, `redact` re-scans the sanitized document with the same policy. The receipt records:

- schema and tool versions;
- source and output filenames;
- source and output SHA-256 digests;
- entry counts and selection;
- body policy and detection switches;
- marker mode (`sha256-prefix` or `hmac-sha256`) and fingerprint length;
- finding and severity totals;
- automatic verification status.

SHA-256 proves file identity, not anonymity. The inputs and outputs are not uploaded anywhere.

See the checked-in [sample receipt](examples/sample.receipt.json).

### Compare two traces

Compare a baseline and candidate HAR:

```bash
moon run cmd/main -- compare baseline.safe.har candidate.safe.har
```

Create a JSON report or use the comparison as a CI gate:

```bash
moon run cmd/main -- compare baseline.safe.har candidate.safe.har \
  --format json \
  --report comparison.json \
  --strict
```

Create a bounded HTML report:

```bash
moon run cmd/main -- compare baseline.safe.har candidate.safe.har \
  --format html \
  --max-changes 25 \
  --report comparison.html
```

The comparison:

- matches requests by HTTP method, host, and path;
- excludes query parameters and header values from reports;
- detects added and removed requests;
- reports response-status changes;
- reports duration changes of at least 20 ms and 20% of baseline;
- exits non-zero with `--strict` when any change is present.

The HTML renderer is self-contained, uses a restrictive Content Security Policy, escapes all displayed fields, and caps output at 250 rows.

See the checked-in [comparison report](examples/compare.report.md), [JSON comparison](examples/compare.report.json), and [HTML comparison](examples/compare.report.html).

### JSON audit output

Use JSON when another tool needs to consume the audit result:

```bash
moon run cmd/main -- audit trace.har --format json
```

Write it to a file:

```bash
moon run cmd/main -- audit trace.har \
  --format json \
  --report audit.json
```

`--json` is a shorthand for `--format json`. In JSON mode, stdout contains only the audit document when `--report` is omitted.

The schema includes:

```json
{
  "schema_version": 1,
  "tool": {
    "name": "TraceVeil",
    "version": "1.0.0"
  },
  "source": "trace.har",
  "selection": "all",
  "clean": false,
  "summary": {
    "entries": 1,
    "findings": 12,
    "redactions": 12,
    "high": 8,
    "medium": 3,
    "low": 1
  },
  "findings": []
}
```

Each finding contains `index`, `severity`, `category`, `path`, and the safe `replacement` marker. Original sensitive values are never included.

See the checked-in [sample JSON audit](examples/sample.audit.json).

### SARIF for CI and code scanning

Generate a SARIF 2.1.0 report for CI, GitHub Code Scanning, or another security platform:

```bash
moon run cmd/main -- audit trace.har \
  --format sarif \
  --report trace.sarif
```

Use the same format as a machine-readable verification gate:

```bash
moon run cmd/main -- verify trace.safe.har \
  --format sarif \
  --report verification.sarif
```

The SARIF report:

- declares the official SARIF 2.1.0 schema;
- maps `high`, `medium`, and `low` findings to `error`, `warning`, and `note`;
- publishes stable rule identifiers and remediation help for all ten finding categories;
- carries the HAR path in both physical and logical locations;
- adds a deterministic `traceveil/v1` partial fingerprint for deduplication;
- includes safe redaction markers, but never the original sensitive value.

A clean verification run produces an empty `results` array. A failing verification still writes the report before exiting non-zero, so CI can upload the SARIF and fail the job.

See the checked-in [sample SARIF audit](examples/sample.audit.sarif).

### HTML audit output

Create a self-contained report for humans:

```bash
moon run cmd/main -- audit trace.har \
  --format html \
  --report audit.html
```

Limit the number of rendered findings:

```bash
moon run cmd/main -- audit trace.har \
  --format html \
  --max-findings 25 \
  --report audit.html
```

The HTML report:

- requires no JavaScript or external assets;
- declares a restrictive Content Security Policy;
- escapes source names, HAR paths, categories, and replacement values;
- truncates long fields;
- defaults to 100 rendered findings and hard-caps the limit at 250.

If findings are omitted, the report says how many were shown and directs machine consumers to the JSON format.

See the checked-in [sample HTML audit](examples/sample.audit.html).

## Custom rules

TraceVeil can load a versioned JSON rule file with `--config`. This is useful for internal header names, proprietary query parameters, customer identifiers, and fields that should be explicitly preserved.

```json
{
  "version": 1,
  "sensitive_headers": ["X-Company-Key"],
  "sensitive_query_keys": ["customer_token"],
  "sensitive_body_keys": ["account_number"],
  "allowed_keys": ["trace_id"],
  "body_policy": "redact",
  "redact_emails": true,
  "redact_ip_addresses": true
}
```

Rules behave as follows:

| Field | Behavior |
|---|---|
| `sensitive_headers` | Redact matching request/response headers as `custom-rule` |
| `sensitive_query_keys` | Redact matching query and URL fragment parameters |
| `sensitive_body_keys` | Redact matching JSON body fields |
| `allowed_keys` | Explicitly preserve a key even when a built-in or custom rule would match |
| `body_policy` | Set the default `redact`, `drop`, or `keep` policy |
| `redact_emails` | Enable or disable email detection |
| `redact_ip_addresses` | Enable or disable IPv4 detection |

Key matching is case-insensitive and ignores punctuation. For example, `X-Company-Key` and `x_company_key` match the same normalized key.

Command-line `--body` takes precedence over the config file. An invalid config version, field type, or body policy fails before the HAR is processed.

## Example output

The checked-in [sample report](examples/sample.report.md) identifies authorization headers, cookies, query tokens, a JSON password, an email address, an IP address, an API key, and a server IP. The sanitized [sample HAR](examples/sample.safe.har) retains the request path, query parameter names, response status, timings, and payload shape.

## Library API

```moonbit
let options = @traceveil.RedactionOptions::new(
  body_policy=@traceveil.Drop,
)

let result = @traceveil.sanitize_har(
  har_source,
  source_name="trace.har",
  options~,
)

println(result.sanitized_har())
println(result.report())
```

Lower-level helpers are also available:

```moonbit
let clean_text = @traceveil.sanitize_text("mail alice@example.com")
let clean_url = @traceveil.sanitize_url(
  "https://api.example.com/?token=secret&page=2",
)
```

## Safety model

TraceVeil is a deterministic, best-effort sanitizer. It does not prove that every secret has been removed.

- Always review sanitized output before publishing it.
- Never place a real production HAR in a public issue or repository.
- Use synthetic fixtures for tests and demonstrations.
- Treat retained request metadata as potentially sensitive.
- Protect any HMAC key as a secret; rotating it changes future pseudonyms and breaks equality linkage with prior outputs.
- HMAC reduces offline guessing of low-entropy values but does not prevent linkage between equal values and is not a formal anonymity guarantee.
- Add organization-specific rules for proprietary credential formats when needed.

See [SECURITY.md](SECURITY.md) for reporting vulnerabilities.

## Project status

The current implementation includes:

- core logic in MoonBit with the official `moonbitlang/x` library
- a native CLI backed by `moonbitlang/x/fs`
- deterministic text, URL, header, cookie, query, and JSON-body redaction
- project-specific JSON rules and allowlists
- Markdown audit reports
- structured JSON audit reports for CI
- SARIF 2.1.0 reports for CI and code scanning
- bounded, script-free HTML audit reports
- page-level and entry-level trace selection
- pass/fail verification gates for sanitized traces
- baseline/candidate HAR regression comparison
- deterministic redaction receipts with SHA-256 digests
- optional HMAC-SHA256 keyed fingerprints with key-free receipts and reports
- a deterministic one-command demo with digest-verified artifacts, including baseline suppression
- graded CI audit thresholds through `--fail-on`
- cross-platform native release archives built from tagged commits
- atomic multi-HAR bundles with deterministic per-file manifests
- reviewable CI baselines with safe markers and SARIF suppressions
- automated tests covering the main redaction paths
- a checked-in end-to-end HAR example and report
- a final [acceptance guide](docs/ACCEPTANCE.md) and [AI usage statement](docs/AI_USAGE.md)

The `1.0.0` release freezes the feature scope, aligns code/package/tag versions, and adds the final acceptance and AI-use documentation. See [docs/ACCEPTANCE.md](docs/ACCEPTANCE.md) for reproducible verification evidence.

## Development

```bash
moon fmt --check
moon check -d
moon test
```

CI installs the current MoonBit toolchain, prints its full version, and normalizes formatting in the temporary checkout before running warning-free checks and tests. This prevents formatter-only drift from blocking functional validation.

Run the end-to-end smoke test:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\smoke.ps1
```

On a Unix-like shell:

```bash
sh scripts/smoke.sh
```

Run the complete submission acceptance gate:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\acceptance.ps1
```

```bash
sh scripts/acceptance.sh
```

The acceptance gate runs formatting, warning-free checks, all tests, a Release build, CLI version verification, the privacy smoke suite, `moon package`, package-content checks, native release packaging, and checksum verification. GitHub Actions runs the same shell gate, so the acceptance claims in the application are exercised on every push.

## Why it does not duplicate existing Mooncakes packages

As of 2026-12-09, mooncakes.io contains HAR parsing/performance tools such as `cpypypypy/har-toolkit` and `k5111114s/xb123`, plus generic text redaction packages. TraceVeil combines HAR-aware traversal, credential classification, stable sanitization, and publishable audit reports into one workflow. General diff, parsing, and redaction dependencies remain complementary rather than being reimplemented.

## License

Apache-2.0. See [LICENSE](LICENSE).
