$ErrorActionPreference = "Stop"

$tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) "traceveil-smoke"
New-Item -ItemType Directory -Force -Path $tmpDir | Out-Null

moon run cmd/main -- redact examples/sample.har `
  --out (Join-Path $tmpDir "sample.safe.har") `
  --report (Join-Path $tmpDir "sample.report.md")

$forbidden = @(
  "tok_live_demo_123",
  "cookie-session-demo",
  "demo.jwt.token",
  "correct-horse-battery-staple",
  "alice@example.com",
  "203.0.113.42",
  "key_live_demo_456",
  "response-cookie-demo",
  "198.51.100.23"
)

$files = @(
  (Join-Path $tmpDir "sample.safe.har"),
  (Join-Path $tmpDir "sample.report.md")
)

foreach ($value in $forbidden) {
  $match = Select-String -LiteralPath $files -Pattern $value -SimpleMatch
  if ($match) {
    throw "Sensitive sample value remained after redaction: $value"
  }
}

Write-Host "TraceVeil smoke test passed."
