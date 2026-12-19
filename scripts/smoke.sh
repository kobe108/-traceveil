#!/bin/sh
set -eu

tmp_dir="${TMPDIR:-/tmp}/traceveil-smoke"
mkdir -p "$tmp_dir"

moon run cmd/main -- redact examples/sample.har \
  --out "$tmp_dir/sample.safe.har" \
  --report "$tmp_dir/sample.report.md" \
  --receipt "$tmp_dir/sample.receipt.json"

moon run cmd/main -- redact examples/sample.har \
  --body drop \
  --out "$tmp_dir/sample.drop.safe.har" \
  --report "$tmp_dir/sample.drop.report.md" \
  --receipt "$tmp_dir/sample.drop.receipt.json"

demo_dir="$tmp_dir/demo"
moon run cmd/main -- demo --out-dir "$demo_dir"

bundle_input="$tmp_dir/bundle-input"
bundle_output="$tmp_dir/bundle-output"
rm -rf "$bundle_input" "$bundle_output"
mkdir -p "$bundle_input"
cp examples/sample.har "$bundle_input/sample.har"
cp examples/multi-page.har "$bundle_input/multi.har"
moon run cmd/main -- bundle "$bundle_input" --out-dir "$bundle_output"

smoke_key="traceveil-smoke-hmac-key-2026"
TRACEVEIL_SMOKE_KEY="$smoke_key" \
  moon run cmd/main -- redact examples/sample.har \
  --key-env TRACEVEIL_SMOKE_KEY \
  --out "$tmp_dir/sample.keyed.safe.har" \
  --report "$tmp_dir/sample.keyed.report.md" \
  --receipt "$tmp_dir/sample.keyed.receipt.json"

moon run cmd/main -- redact examples/custom-rules.har \
  --config examples/traceveil.rules.json \
  --out "$tmp_dir/custom-rules.safe.har" \
  --report "$tmp_dir/custom-rules.report.md"

moon run cmd/main -- audit examples/sample.har \
  --format json \
  --report "$tmp_dir/sample.audit.json"

moon run cmd/main -- audit examples/sample.har \
  --format sarif \
  --report "$tmp_dir/sample.audit.sarif"

moon run cmd/main -- audit examples/sample.har \
  --format json \
  --fail-on none \
  --report "$tmp_dir/sample.threshold-pass.json"

if moon run cmd/main -- audit examples/sample.har \
  --format json \
  --fail-on high \
  --report "$tmp_dir/sample.threshold-fail.json" 2>/dev/null
then
  echo "Audit --fail-on high accepted a high-severity finding" >&2
  exit 1
fi
if [ ! -f "$tmp_dir/sample.threshold-fail.json" ]; then
  echo "Audit --fail-on did not write its report before failing" >&2
  exit 1
fi

baseline_path="$tmp_dir/sample.baseline.json"
moon run cmd/main -- audit examples/sample.har \
  --format json \
  --write-baseline "$baseline_path" \
  --report "$tmp_dir/sample.baseline-audit.json"
if [ "$(grep -c '"replacement":' "$baseline_path")" -ne 12 ]; then
  echo "Audit baseline fingerprint count is invalid" >&2
  exit 1
fi

baseline_sarif="$tmp_dir/sample.baseline.sarif"
moon run cmd/main -- audit examples/sample.har \
  --format sarif \
  --baseline "$baseline_path" \
  --strict \
  --report "$baseline_sarif"
for expected in \
  '"baselineApplied": true' \
  '"suppressed": 12' \
  '"newFindings": 0' \
  '"baselineState": "unchanged"' \
  '"suppressions": ['
do
  if ! grep -F "$expected" "$baseline_sarif" >/dev/null; then
    echo "SARIF baseline metadata is invalid: $expected" >&2
    exit 1
  fi
done

changed_har="$tmp_dir/sample.changed.har"
sed 's/tok_live_demo_123/tok_live_demo_changed_999/g' examples/sample.har > "$changed_har"
changed_baseline="$tmp_dir/sample.changed.baseline.json"
if moon run cmd/main -- audit "$changed_har" \
  --format json \
  --baseline "$baseline_path" \
  --strict \
  --report "$changed_baseline" 2>/dev/null
then
  echo "Baseline failed to detect changed credential values" >&2
  exit 1
fi
if ! grep -F '"suppressed": 10' "$changed_baseline" >/dev/null ||
  ! grep -F '"new_findings": 2' "$changed_baseline" >/dev/null
then
  echo "Changed-value baseline summary is invalid" >&2
  exit 1
fi

moon run cmd/main -- audit examples/sample.har \
  --format html \
  --max-findings 2 \
  --report "$tmp_dir/sample.audit.html"

moon run cmd/main -- redact examples/multi-page.har \
  --page page_checkout \
  --out "$tmp_dir/checkout.safe.har" \
  --report "$tmp_dir/checkout.report.md"

moon run cmd/main -- verify "$tmp_dir/sample.safe.har" \
  --format json \
  --report "$tmp_dir/sample.verification.json"

moon run cmd/main -- verify "$tmp_dir/sample.safe.har" \
  --format sarif \
  --report "$tmp_dir/sample.verification.sarif"

moon run cmd/main -- compare \
  examples/compare-baseline.har \
  examples/compare-candidate.har \
  --format json \
  --report "$tmp_dir/comparison.json"

moon run cmd/main -- compare \
  examples/compare-baseline.har \
  examples/compare-candidate.har \
  --report "$tmp_dir/comparison.md"

moon run cmd/main -- compare \
  examples/compare-baseline.har \
  examples/compare-candidate.har \
  --format html \
  --max-changes 2 \
  --report "$tmp_dir/comparison.html"

for forbidden in \
  tok_live_demo_123 \
  cookie-session-demo \
  demo.jwt.token \
  correct-horse-battery-staple \
  alice@example.com \
  203.0.113.42 \
  key_live_demo_456 \
  response-cookie-demo \
  198.51.100.23
do
  if grep -F "$forbidden" \
    "$tmp_dir/sample.safe.har" \
    "$tmp_dir/sample.report.md" \
    "$tmp_dir/sample.receipt.json" \
    "$tmp_dir/sample.drop.safe.har" \
    "$tmp_dir/sample.drop.report.md" \
    "$tmp_dir/sample.drop.receipt.json" \
    "$tmp_dir/sample.keyed.safe.har" \
    "$tmp_dir/sample.keyed.report.md" \
    "$tmp_dir/sample.keyed.receipt.json" \
    "$tmp_dir/sample.audit.sarif" \
    "$demo_dir/sample.safe.har" \
    "$demo_dir/sample.report.md" \
    "$demo_dir/sample.receipt.json" \
    "$demo_dir/sample.audit.sarif" \
    "$demo_dir/sample.baseline.json" \
    "$demo_dir/sample.baseline.sarif" \
    "$bundle_output/sample.safe.har" \
    "$bundle_output/sample.report.md" \
    "$bundle_output/sample.receipt.json" \
    "$bundle_output/sample.audit.sarif" \
    "$baseline_path" \
    "$tmp_dir/sample.baseline-audit.json" \
    "$baseline_sarif"
  then
    echo "Sensitive sample value remained after redaction: $forbidden" >&2
    exit 1
  fi
done

source_hash=$(sha256sum examples/sample.har | cut -d' ' -f1)
output_hash=$(sha256sum "$tmp_dir/sample.safe.har" | cut -d' ' -f1)
for expected in \
  '"verified": true' \
  "\"sha256\": \"$source_hash\"" \
  "\"sha256\": \"$output_hash\""
do
  if ! grep -F "$expected" "$tmp_dir/sample.receipt.json" >/dev/null; then
    echo "Redaction receipt is invalid: $expected" >&2
    exit 1
  fi
done

for expected in \
  '"version": "2.1.0"' \
  '"name": "TraceVeil"' \
  '"semanticVersion": "0.15.0"' \
  '"traceveil/v1":'
do
  if ! grep -F "$expected" "$tmp_dir/sample.audit.sarif" >/dev/null; then
    echo "SARIF audit metadata is invalid: $expected" >&2
    exit 1
  fi
done
if [ "$(grep -c '"ruleId":' "$tmp_dir/sample.audit.sarif")" -ne 12 ]; then
  echo "SARIF audit result count is invalid" >&2
  exit 1
fi
if ! grep -F '"results": []' "$tmp_dir/sample.verification.sarif" >/dev/null; then
  echo "Clean SARIF verification should have no results" >&2
  exit 1
fi
if ! grep -F '"body_policy": "drop"' "$tmp_dir/sample.drop.receipt.json" >/dev/null ||
  ! grep -F '[REDACTED:body]' "$tmp_dir/sample.drop.safe.har" >/dev/null
then
  echo "Drop body policy verification failed" >&2
  exit 1
fi
if ! grep -F '"marker_mode": "hmac-sha256"' "$tmp_dir/sample.keyed.receipt.json" >/dev/null ||
  ! grep -F '"fingerprint_length": 16' "$tmp_dir/sample.keyed.receipt.json" >/dev/null ||
  ! grep -E '\[REDACTED:authorization:[0-9a-f]{16}\]' "$tmp_dir/sample.keyed.safe.har" >/dev/null
then
  echo "HMAC-keyed receipt or markers are invalid" >&2
  exit 1
fi
for keyed_file in \
  "$tmp_dir/sample.keyed.safe.har" \
  "$tmp_dir/sample.keyed.report.md" \
  "$tmp_dir/sample.keyed.receipt.json"
do
  if grep -F "$smoke_key" "$keyed_file" >/dev/null; then
    echo "HMAC key leaked into output: $keyed_file" >&2
    exit 1
  fi
done
if TRACEVEIL_MISSING_KEY= \
  moon run cmd/main -- redact examples/sample.har \
  --key-env TRACEVEIL_MISSING_KEY \
  --out "$tmp_dir/missing-key.safe.har" 2>/dev/null
then
  echo "Missing HMAC key was accepted" >&2
  exit 1
fi

for expected in \
  '"version": "0.15.0"' \
  '"artifacts": 10' \
  '"findings": 12' \
  '"verified": true' \
  '"baseline_fingerprints": 12' \
  '"comparison_changes": 4'
do
  if ! grep -F "$expected" "$demo_dir/demo.manifest.json" >/dev/null; then
    echo "Demo manifest is invalid: $expected" >&2
    exit 1
  fi
done
for required in \
  sample.safe.har \
  sample.report.md \
  sample.receipt.json \
  sample.audit.json \
  sample.audit.sarif \
  sample.baseline.json \
  sample.baseline.sarif \
  sample.verification.sarif \
  compare.report.json \
  compare.report.html
do
  if [ ! -f "$demo_dir/$required" ]; then
    echo "Demo artifact is missing: $required" >&2
    exit 1
  fi
done

for expected in \
  '"version": "0.15.0"' \
  '"files": 2' \
  '"entries": 4' \
  '"findings": 20' \
  '"verified": true' \
  '"marker_mode": "sha256-prefix"'
do
  if ! grep -F "$expected" "$bundle_output/bundle.manifest.json" >/dev/null; then
    echo "Bundle manifest is invalid: $expected" >&2
    exit 1
  fi
done
for stem in sample multi
do
  for suffix in safe.har report.md receipt.json audit.sarif
  do
    if [ ! -f "$bundle_output/$stem.$suffix" ]; then
      echo "Bundle artifact is missing: $stem.$suffix" >&2
      exit 1
    fi
  done
done

bad_bundle_input="$tmp_dir/bundle-invalid-input"
bad_bundle_output="$tmp_dir/bundle-invalid-output"
rm -rf "$bad_bundle_input" "$bad_bundle_output"
mkdir -p "$bad_bundle_input"
cp examples/sample.har "$bad_bundle_input/sample.har"
printf '%s\n' '{not valid HAR' > "$bad_bundle_input/broken.har"
if moon run cmd/main -- bundle "$bad_bundle_input" --out-dir "$bad_bundle_output" 2>/dev/null
then
  echo "Invalid bundle input was accepted" >&2
  exit 1
fi
if [ -e "$bad_bundle_output" ]; then
  echo "Invalid bundle wrote partial output" >&2
  exit 1
fi

for forbidden in \
  custom-header-secret \
  custom-query-secret \
  account-secret \
  builtin-secret
do
  if grep -F "$forbidden" \
    "$tmp_dir/custom-rules.safe.har" \
    "$tmp_dir/custom-rules.report.md"
  then
    echo "Custom rule failed to redact: $forbidden" >&2
    exit 1
  fi
done

for allowed in public-token trace-123 trace-body trace-response
do
  if ! grep -F "$allowed" "$tmp_dir/custom-rules.safe.har" >/dev/null; then
    echo "Allowlisted value was unexpectedly removed: $allowed" >&2
    exit 1
  fi
done

for expected in \
  '"schema_version": 1' \
  '"clean": false' \
  '"findings": 12' \
  '"redactions": 12'
do
  if ! grep -F "$expected" "$tmp_dir/sample.audit.json" >/dev/null; then
    echo "JSON audit output is missing: $expected" >&2
    exit 1
  fi
done

for expected in \
  '<!doctype html>' \
  'Showing 2 of 12 findings' \
  'Content-Security-Policy'
do
  if ! grep -F "$expected" "$tmp_dir/sample.audit.html" >/dev/null; then
    echo "HTML audit output is missing: $expected" >&2
    exit 1
  fi
done

if ! grep -F 'page_checkout' "$tmp_dir/checkout.safe.har" >/dev/null; then
  echo 'Page selection removed the requested page' >&2
  exit 1
fi

for forbidden in page_admin 'Admin console' admin-secret admin_page
do
  if grep -F "$forbidden" "$tmp_dir/checkout.safe.har"; then
    echo "Page selection left unrelated content: $forbidden" >&2
    exit 1
  fi
done

if ! grep -F 'Selection: `page: page_checkout`' \
  "$tmp_dir/checkout.report.md" >/dev/null
then
  echo 'Page selection metadata is missing from the report' >&2
  exit 1
fi

for expected in '"clean": true' '"findings": 0'
do
  if ! grep -F "$expected" "$tmp_dir/sample.verification.json" >/dev/null; then
    echo "Verification report is invalid: $expected" >&2
    exit 1
  fi
done

for expected in \
  '"changes": 4' \
  '"added": 1' \
  '"removed": 1' \
  '"status_changed": 1' \
  '"duration_changed": 1'
do
  if ! grep -F "$expected" "$tmp_dir/comparison.json" >/dev/null; then
    echo "Comparison report is invalid: $expected" >&2
    exit 1
  fi
done

for forbidden in baseline-demo-token candidate-demo-token
do
  if grep -F "$forbidden" \
    "$tmp_dir/comparison.json" \
    "$tmp_dir/comparison.md"
  then
    echo "Comparison report exposed query token: $forbidden" >&2
    exit 1
  fi
done

for expected in 'Showing 2 of 4 changes' 'Content-Security-Policy'
do
  if ! grep -F "$expected" "$tmp_dir/comparison.html" >/dev/null; then
    echo "HTML comparison is missing: $expected" >&2
    exit 1
  fi
done

for forbidden in baseline-demo-token candidate-demo-token
do
  if grep -F "$forbidden" "$tmp_dir/comparison.html"; then
    echo "HTML comparison exposed query token: $forbidden" >&2
    exit 1
  fi
done

if moon run cmd/main -- verify examples/sample.har >/dev/null 2>&1; then
  echo "Verification accepted an unsafe trace" >&2
  exit 1
fi

if moon run cmd/main -- compare \
  examples/compare-baseline.har \
  examples/compare-candidate.har \
  --strict >/dev/null 2>&1
then
  echo "Strict comparison accepted changed traces" >&2
  exit 1
fi

echo "TraceVeil smoke test passed."
