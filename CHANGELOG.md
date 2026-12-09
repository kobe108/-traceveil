# Changelog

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
