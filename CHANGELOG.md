# Changelog

## 1.0.0 - 2026-12-19

- Froze the TraceVeil feature scope for final acceptance.
- Added `docs/ACCEPTANCE.md` mapping the package to all six public hackathon criteria.
- Added `docs/AI_USAGE.md` with transparent AI-assistance and participant-responsibility statements.
- Added final documentation checks to module packaging acceptance.
- Aligned source, package, tag, and release versions at `1.0.0`.

## 0.15.0 - 2026-12-19

- Added deterministic audit baseline creation with `--write-baseline`.
- Added baseline-aware `--baseline` filtering for JSON and SARIF audits.
- Added SARIF `suppressions`, `baselineState`, and run-level baseline totals.
- Made `--strict` and `--fail-on` ignore accepted baseline findings while still detecting changed values.
- Added baseline artifacts to the reproducible demo and CLI smoke suite.

## 0.14.0 - 2026-12-19

- Added `bundle <input-dir> --out-dir <dir>` for deterministic multi-HAR processing.
- Added per-file safe HAR, Markdown report, receipt, and SARIF outputs.
- Added `bundle.manifest.json` with aggregate and per-file digests and severity totals.
- Added all-or-nothing precomputation so invalid inputs do not create partial output.
- Shared CLI option-loading helpers across single-file and bundle workflows.

## 0.13.1 - 2026-12-19

- Fixed Unix acceptance and release packaging for MoonBit executables emitted as `main.exe`.
- Kept compatibility with toolchains that emit an extensionless `main` binary.
- Revalidated Linux/Windows archive extraction, standalone demos, and GitHub Release publishing.

## 0.13.0 - 2026-12-19

- Added `audit --fail-on none|low|medium|high|any` severity gates.
- Added `RedactionResult::at_or_above_count` for reusable threshold checks.
- Added Windows and Linux native release packaging scripts with SHA-256 checksums.
- Added a tag-triggered release workflow that builds archives, verifies standalone demos, and publishes GitHub Releases.
- Extended acceptance checks to execute the native binary and verify the release archive checksum.

## 0.12.0 - 2026-12-19

- Added the built-in `demo --out-dir <dir>` command.
- Added deterministic generation of HAR, Markdown, JSON, SARIF, and HTML demo artifacts.
- Added `demo.manifest.json` with input digests, output digests, and verification summary.
- Added checked-in verification SARIF and demo manifest examples.
- Extended CLI smoke tests and acceptance gates to validate every demo digest.

## 0.11.0 - 2026-12-17

- Added optional HMAC-SHA256 marker fingerprints through `--key-env`.
- Increased keyed marker fingerprints to 16 hex characters while retaining the compatible SHA-256 default.
- Recorded marker mode and fingerprint length in redaction reports and receipts without including the key.
- Added deterministic, key-scope, key-free-output, missing-key, and CLI smoke tests.
- Kept verification idempotent without requiring the HMAC key.

## 0.10.1 - 2026-12-17

- Fixed automatic verification after `redact --body drop`.
- Treated `[REDACTED:body]` as an idempotent drop-policy marker.
- Added CLI smoke coverage for successful and failing SARIF verification.
- Added one-command Windows and Unix acceptance gates and wired them into CI.
- Added package-content checks for the CLI, core files, and SARIF example.

## 0.10.0 - 2026-12-11

- Added SARIF 2.1.0 output for `audit --format sarif`.
- Added SARIF output for clean and failing `verify --format sarif` runs.
- Added stable `traceveil/v1` finding fingerprints for deduplication.
- Added ten rule descriptors with remediation help and severity mapping.
- Added validated SARIF examples and end-to-end smoke coverage.

## 0.9.0 - 2026-12-11

- Added deterministic redaction receipts with input/output SHA-256 digests.
- Added policy, selection, findings, and verification metadata to receipts.
- Made `redact` automatically verify sanitized output before writing.
- Added the optional `redact --receipt <path>` CLI flag.
- Added digest, policy, secret-free, and option-scope tests.
- Replaced unstable runtime string hashes with fixed SHA-256 marker prefixes.

## 0.8.0 - 2026-12-11

- Fixed CI against MoonBit formatter drift by normalizing formatting before checks.
- Added self-contained HTML HAR comparison reports.
- Added `compare --format html` and `compare --max-changes`.
- Added CSP, HTML escaping, field truncation, and a 250-row comparison cap.
- Added query-token privacy and bounded-rendering tests for comparison HTML.

## 0.7.0 - 2026-12-11

- Added `compare` for baseline/candidate HAR regression analysis.
- Added method/host/path matching without exposing query parameters.
- Added added, removed, status-change, and significant-duration-change reports.
- Added structured JSON comparison output and a `--strict` CI gate.
- Added endpoint comparison fixtures and query-token privacy tests.

## 0.6.0 - 2026-12-11

- Added the `verify` command for sanitized HAR safety gates.
- Added PASS/FAIL text reports and CI-friendly JSON verification output.
- Verification exits non-zero when residual sensitive findings remain.
- Added public `verify_har` library API with page/entry selection support.
- Made redaction markers idempotent across repeated sanitization.

## 0.5.0 - 2026-12-11

- Added `--page <id>` and `--entry <index>` trace selection.
- Added pre-redaction filtering so unselected entries and page metadata are removed.
- Added selection metadata to Markdown, JSON, and HTML reports.
- Added validation for missing pages and out-of-range entry indexes.
- Improved CLI errors so selection failures are distinct from invalid HAR JSON.

## 0.4.0 - 2026-12-10

- Added a self-contained HTML audit report.
- Added `audit --format html` and configurable `--max-findings`.
- Added HTML escaping for source names, HAR paths, categories, and replacements.
- Added per-field truncation and a hard 250-row rendering cap.
- Added a restrictive Content Security Policy with no scripts or external assets.
- Added escaped-content, redaction, truncation, and row-limit tests.

## 0.3.0 - 2026-12-10

- Added a versioned JSON audit schema for CI integrations.
- Added `audit --format json`, `audit --json`, and JSON report files.
- Added stable summary counts and safe finding details without original secrets.
- Changed `keep` body policy to retain harmless JSON text while redacting explicit credential fields.
- Tightened IPv4 detection to reject invalid octets and dotted version chains.
- Rejected empty custom rule names while continuing to validate config versions and types.

## 0.2.0 - 2026-12-10

- Added versioned `.traceveil.json` rule configuration.
- Added custom sensitive headers, query keys, and JSON body fields.
- Added allowlists that override built-in and custom rules.
- Added configurable body policy, email detection, and IPv4 detection.
- Added `--config` support to the native CLI.
- Added rule parsing, validation, precedence, and allowlist tests.

## 0.1.0 - 2026-12-09

Initial implementation.

- Added HAR-aware privacy scanning and redaction.
- Added stable markers for credentials and personal identifiers.
- Added `audit` and `redact` CLI commands.
- Added body policies: `redact`, `drop`, and `keep`.
- Added Markdown privacy reports.
- Added a synthetic end-to-end HAR fixture and report.
- Added automated MoonBit tests and CI configuration.
