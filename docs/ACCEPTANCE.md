# TraceVeil Acceptance Guide

This document maps the final `v1.0.0` package to the six public acceptance
criteria of the 2026 MoonBit Hackathon and provides reproducible verification
commands.

## Acceptance criteria mapping

| Criterion | Evidence in TraceVeil |
| --- | --- |
| MoonBit first | Core parsing, redaction, verification, comparison, baseline, reports, CLI, and tests are implemented in MoonBit. Runtime and file-system support use official `moonbitlang/core` and `moonbitlang/x` packages. |
| Public repository | Development is recorded in public commits, tags `v0.10.1` through `v1.0.0`, Issues/PR records when used, GitHub Actions runs, and GitHub Releases. |
| Runnable output | README, synthetic HAR fixtures, deterministic demo, CLI smoke tests, 30 unit tests, one-command acceptance scripts, and native Windows/Linux archives are included. |
| Meaningful work | The project implements a complete HAR privacy workflow: semantic redaction, HMAC fingerprints, receipts, SARIF, regression comparison, reproducible demo, atomic bundles, CI thresholds, and baselines. |
| Open-source compliance | The repository is licensed under Apache-2.0. Dependencies are official MoonBit packages; no unlicensed fixture or copied code is included. |
| Explainable AI | [AI_USAGE.md](AI_USAGE.md) records how AI assisted and which responsibilities remain with the participant. |

## Reproducible verification

Prepare the current MoonBit toolchain and run:

```bash
moon update
sh scripts/acceptance.sh
```

On Windows PowerShell:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\acceptance.ps1
```

The acceptance scripts verify:

- formatting and warning-free type checking;
- 30 unit tests;
- Release CLI build and direct native-binary version output;
- ordinary, `drop`, HMAC-keyed, and invalid-key redaction paths;
- JSON, HTML, and SARIF audit output;
- baseline creation, suppression, and changed-value detection;
- reproducible demo generation and every manifest SHA-256;
- atomic multi-HAR bundle success and invalid-input failure;
- module packaging and integrity of key delivery files;
- native release archive packaging and checksum generation.

## Demonstration commands

```bash
# Reproducible full workflow
moon run cmd/main -- demo --out-dir demo-output

# Single-file audit and redaction
moon run cmd/main -- audit examples/sample.har --format sarif --report audit.sarif
moon run cmd/main -- redact examples/sample.har \
  --out sample.safe.har \
  --receipt sample.receipt.json

# CI baseline workflow
moon run cmd/main -- audit trace.har \
  --format json \
  --write-baseline trace.baseline.json \
  --report audit.json
moon run cmd/main -- audit trace.har \
  --format sarif \
  --baseline trace.baseline.json \
  --strict \
  --report baselined.sarif

# Batch directory workflow
moon run cmd/main -- bundle traces/ --out-dir sanitized/
```

## Release evidence

- Tags: `v0.10.1`, `v0.11.0`, `v0.12.0`, `v0.13.0`, `v0.13.1`, `v0.14.0`,
  `v0.15.0`, and final `v1.0.0`.
- Module package: `moon package` creates
  `_build/publish/kobe108-traceveil-1.0.0.zip`.
- Native archives are built on Linux and Windows, checksum-verified, extracted,
  and tested from a clean directory before GitHub Release publication.
- `.github/workflows/ci.yml` runs the same acceptance script used locally.
- `.github/workflows/release.yml` publishes native archives and `.sha256`
  files for `v*` tags.

## Security and scope boundaries

TraceVeil is a deterministic best-effort privacy tool, not a formal
anonymization system.

- Custom or unknown secret formats require explicit configuration.
- Preserved paths and metadata can still identify a user or system.
- HMAC reduces offline guessing for keyed fingerprints but preserves equality
  linkage; keys must be managed as secrets.
- The project does not upload or host real HAR traces.
- Review generated artifacts before publishing them.

## Final checklist

- [x] Apache-2.0 license present.
- [x] README covers installation, usage, safety, and limitations.
- [x] Synthetic examples and deterministic demo are checked in.
- [x] Unit, smoke, CLI, baseline, SARIF, bundle, and release checks exist.
- [x] AI use is disclosed and participant responsibilities are explicit.
- [x] Final source version matches package version, tag, and release artifacts.
