# TraceVeil project proposal

## One-line pitch

TraceVeil turns a sensitive browser HAR trace into a debug artifact that can be reviewed, attached to an issue, or used with AI tools without publishing credentials or personal data.

## Why this problem matters

HAR is a common evidence format for frontend, backend, mobile-web, and performance debugging. The useful evidence and the sensitive evidence are mixed together:

- request paths and timings help diagnose a failure;
- cookies and authorization values identify the user and grant account access;
- payloads may contain passwords, email addresses, and internal infrastructure details.

The current workaround is usually manual deletion or a generic search-and-replace script. Both are error-prone, and both can destroy the structure required by HAR viewers.

## Existing Mooncakes landscape

Checked on 2026-12-09:

- `cpypypypy/har-toolkit` is a validated HAR 1.2 parser and performance analysis toolkit.
- `k5111114s/xb123` provides another HAR parsing and analysis implementation.
- `sujy123456/lunasieve` and `123123213weqw/moon_scrub` provide generic sensitive-data detection or redaction.
- Mooncakes also contains mature text diff, JSON, and security-header packages.

TraceVeil does not attempt to replace those packages. Its contribution is the end-to-end HAR privacy workflow:

1. understand HAR structure;
2. classify sensitive locations with semantic context;
3. replace values with deterministic markers;
4. preserve the diagnostic structure;
5. generate a safe review report.

## Users

- frontend and full-stack developers preparing a bug report
- support engineers sharing network evidence with engineering
- QA engineers attaching reproducible network captures
- open-source maintainers reviewing user-submitted traces
- developers using AI assistants that should receive the minimum sensitive context

## MVP scope

- Native CLI with `audit` and `redact` commands
- Header, cookie, query, URL, server-IP, email, IPv4, and JSON-body rules
- `redact`, `drop`, and `keep` body policies
- Markdown report suitable for GitHub
- Reusable MoonBit library API
- Deterministic example and automated tests
- Page-level and entry-level trace selection

## Non-goals

- claiming formal anonymity
- replacing an organization's secret-management or DLP system
- uploading traces to a remote service
- supporting every proprietary HAR extension in the first release
- blindly redacting harmless numbers or product version strings

## Milestones

### December: useful v0.1

- Publish the current library and CLI.
- Validate against synthetic HAR fixtures.
- Add CI formatting, warning-free checks, and tests.
- Add real developer documentation and a contribution guide.

### Focused trace selection

- Select one page by HAR `pageref` or one zero-based entry index.
- Remove unrelated entries and page metadata before redaction.
- Record the selection in Markdown, JSON, and HTML reports.

### Sanitized trace verification

- Re-scan a candidate HAR with the active rule set.
- Treat existing TraceVeil markers as idempotent.
- Return pass/fail text or JSON and fail CI when residuals remain.

### Verifiable redaction receipt

- Verify sanitized output before writing.
- Record input/output SHA-256 digests, policy, selection, and finding counts.
- Resolve the receipt and sanitized file without timestamps or random state.

### SARIF review integration

- Emit SARIF 2.1.0 from both audit and verification commands.
- Map categories and severities to stable rules without exposing original values.
- Add deterministic partial fingerprints for CI deduplication.

### Keyed HMAC fingerprints

- Read a 16+ character HMAC key from a named environment variable.
- Derive deterministic 16-hex-character markers without writing the key to any artifact.
- Keep verification idempotent without requiring the key.
- Record marker mode and fingerprint length in reports and receipts.

### Submission acceptance gate

- Make `drop` body redaction idempotent and verify cleanly after redaction.
- Exercise both clean and failing SARIF verification through the real CLI.
- Package the module and validate its required delivery files in one command.
- Run the same acceptance script in CI.

### Reproducible demo

- Generate HAR, Markdown, JSON, SARIF, and HTML outputs with one built-in command.
- Record input/output digests and verification status in a deterministic manifest.
- Avoid timestamps and machine-specific paths so reviewers can reproduce every digest.
- Validate all generated files and hashes in both PowerShell and Unix smoke scripts.

### Release engineering and CI thresholds

- Allow `audit --fail-on` to block CI at `none`, `low`, `medium`, `high`, or `any`.
- Package native Windows and Linux executables with examples and deterministic release metadata.
- Generate and verify SHA-256 checksums before publishing tag artifacts.
- Extract each archive and run its standalone `--version` and `demo` commands in CI.

### Atomic HAR bundles

- Process all top-level HAR files in a directory in deterministic filename order.
- Emit safe HAR, report, receipt, and SARIF artifacts for every source file.
- Summarize entry, finding, severity, verification, and digest metadata in `bundle.manifest.json`.
- Precompute and verify the entire batch before creating output, preventing partial publication.

### Baseline suppression for CI

- Save reviewed findings as path, category, and safe replacement fingerprints.
- Treat equal findings as suppressed and changed values as new findings.
- Add SARIF suppressions and baseline state without exposing original values.
- Apply `--strict` and `--fail-on` to new findings only.

### Final acceptance release

- Freeze feature scope and align source, package, tag, and release versions at `1.0.0`.
- Map the implementation to every public hackathon acceptance criterion.
- Publish explicit AI-assistance and participant-responsibility documentation.
- Re-run local acceptance and Linux/Windows release verification from the final tag.

### HAR regression comparison

- Compare sanitized traces by method, host, and path.
- Detect added/removed requests, status changes, and significant timing changes.
- Provide text/JSON/HTML reports and a strict CI gate.

### Configurable v0.2

- Added a user rule file for custom header names, query keys, and body fields.
- Added allowlists for expected public identifiers.
- Added JSON output for CI integrations.
- Added a bounded, script-free HTML report renderer.

### Later

- Add HAR bundle selection by page or entry ID.
- Add redaction verification against a preflight rule set.
- Package standalone release binaries.

## Acceptance criteria for the December version

- `moon check -d` passes with no warnings.
- `moon test` passes.
- `traceveil demo --out-dir <dir>` reproduces every artifact and manifest digest.
- `audit --fail-on` and native release packaging pass the one-command acceptance gate.
- Invalid bundle input fails without creating partial output; valid bundles pass digest checks.
- Baseline round-trips suppress exact findings and flag changed credential values.
- A sample HAR containing at least eight categories of sensitive data can be sanitized end to end.
- The sanitized sample contains none of the original synthetic secrets.
- The report never repeats the original secret value.
- The sanitized output remains valid JSON and preserves the HAR entry shape.

## Suggested repository description

> Privacy-aware HAR sanitizer in MoonBit: audit browser traces and replace credentials or personal data with stable markers before sharing.

## Suggested topics

`moonbit`, `har`, `privacy`, `security`, `developer-tools`, `http`, `redaction`
