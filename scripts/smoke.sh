#!/bin/sh
set -eu

tmp_dir="${TMPDIR:-/tmp}/traceveil-smoke"
mkdir -p "$tmp_dir"

moon run cmd/main -- redact examples/sample.har \
  --out "$tmp_dir/sample.safe.har" \
  --report "$tmp_dir/sample.report.md"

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
  if grep -F "$forbidden" "$tmp_dir/sample.safe.har" "$tmp_dir/sample.report.md"; then
    echo "Sensitive sample value remained after redaction: $forbidden" >&2
    exit 1
  fi
done

echo "TraceVeil smoke test passed."
