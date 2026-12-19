$ErrorActionPreference = "Stop"

$tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) "traceveil-smoke"
New-Item -ItemType Directory -Force -Path $tmpDir | Out-Null

moon run cmd/main -- redact examples/sample.har `
  --out (Join-Path $tmpDir "sample.safe.har") `
  --report (Join-Path $tmpDir "sample.report.md") `
  --receipt (Join-Path $tmpDir "sample.receipt.json")

$dropSafe = Join-Path $tmpDir "sample.drop.safe.har"
$dropReport = Join-Path $tmpDir "sample.drop.report.md"
$dropReceipt = Join-Path $tmpDir "sample.drop.receipt.json"
moon run cmd/main -- redact examples/sample.har `
  --body drop `
  --out $dropSafe `
  --report $dropReport `
  --receipt $dropReceipt
if ($LASTEXITCODE -ne 0) {
  throw "Drop body policy failed automatic post-redaction verification"
}

$keyedSafe = Join-Path $tmpDir "sample.keyed.safe.har"
$keyedReport = Join-Path $tmpDir "sample.keyed.report.md"
$keyedReceipt = Join-Path $tmpDir "sample.keyed.receipt.json"
$smokeKey = "traceveil-smoke-hmac-key-2026"
$env:TRACEVEIL_SMOKE_KEY = $smokeKey
try {
  moon run cmd/main -- redact examples/sample.har `
    --key-env TRACEVEIL_SMOKE_KEY `
    --out $keyedSafe `
    --report $keyedReport `
    --receipt $keyedReceipt
} finally {
  Remove-Item Env:TRACEVEIL_SMOKE_KEY -ErrorAction SilentlyContinue
}
if ($LASTEXITCODE -ne 0) {
  throw "HMAC-keyed redaction failed"
}

moon run cmd/main -- redact examples/custom-rules.har `
  --config examples/traceveil.rules.json `
  --out (Join-Path $tmpDir "custom-rules.safe.har") `
  --report (Join-Path $tmpDir "custom-rules.report.md")

$auditJson = Join-Path $tmpDir "sample.audit.json"
moon run cmd/main -- audit examples/sample.har `
  --format json `
  --report $auditJson

$auditHtml = Join-Path $tmpDir "sample.audit.html"
moon run cmd/main -- audit examples/sample.har `
  --format html `
  --max-findings 2 `
  --report $auditHtml

$auditSarif = Join-Path $tmpDir "sample.audit.sarif"
moon run cmd/main -- audit examples/sample.har `
  --format sarif `
  --report $auditSarif

$thresholdPass = Join-Path $tmpDir "sample.threshold-pass.json"
moon run cmd/main -- audit examples/sample.har `
  --format json `
  --fail-on none `
  --report $thresholdPass
if ($LASTEXITCODE -ne 0) {
  throw "Audit --fail-on none rejected findings"
}

$thresholdFail = Join-Path $tmpDir "sample.threshold-fail.json"
$previousErrorAction = $ErrorActionPreference
$ErrorActionPreference = "Continue"
moon run cmd/main -- audit examples/sample.har `
  --format json `
  --fail-on high `
  --report $thresholdFail 2>$null | Out-Null
$thresholdFailCode = $LASTEXITCODE
$ErrorActionPreference = $previousErrorAction
if ($thresholdFailCode -eq 0 -or -not (Test-Path -LiteralPath $thresholdFail)) {
  throw "Audit --fail-on high did not fail after writing its report"
}

$baselinePath = Join-Path $tmpDir "sample.baseline.json"
$baselineAudit = Join-Path $tmpDir "sample.baseline-audit.json"
moon run cmd/main -- audit examples/sample.har `
  --format json `
  --write-baseline $baselinePath `
  --report $baselineAudit
if ($LASTEXITCODE -ne 0) {
  throw "Audit failed to write a baseline"
}
$baselineData = Get-Content -Raw $baselinePath | ConvertFrom-Json
if ($baselineData.schema_version -ne 1 -or
    $baselineData.tool.version -ne "0.15.0" -or
    $baselineData.fingerprints.Count -ne 12) {
  throw "Audit baseline document is invalid"
}

$baselineSarif = Join-Path $tmpDir "sample.baseline.sarif"
moon run cmd/main -- audit examples/sample.har `
  --format sarif `
  --baseline $baselinePath `
  --strict `
  --report $baselineSarif
if ($LASTEXITCODE -ne 0) {
  throw "Baseline did not suppress existing findings"
}
$baselineSarifData = Get-Content -Raw $baselineSarif | ConvertFrom-Json
if ($baselineSarifData.runs[0].properties.baselineApplied -ne $true -or
    $baselineSarifData.runs[0].properties.suppressed -ne 12 -or
    $baselineSarifData.runs[0].properties.newFindings -ne 0 -or
    $baselineSarifData.runs[0].results[0].baselineState -ne "unchanged" -or
    $baselineSarifData.runs[0].results[0].suppressions.Count -ne 1) {
  throw "SARIF baseline suppression metadata is invalid"
}

$changedHar = Join-Path $tmpDir "sample.changed.har"
$sampleText = Get-Content -Raw "examples/sample.har"
[IO.File]::WriteAllText(
  $changedHar,
  $sampleText.Replace("tok_live_demo_123", "tok_live_demo_changed_999")
)
$changedBaseline = Join-Path $tmpDir "sample.changed.baseline.json"
$previousErrorAction = $ErrorActionPreference
$ErrorActionPreference = "Continue"
moon run cmd/main -- audit $changedHar `
  --format json `
  --baseline $baselinePath `
  --strict `
  --report $changedBaseline 2>$null | Out-Null
$changedBaselineCode = $LASTEXITCODE
$ErrorActionPreference = $previousErrorAction
if ($changedBaselineCode -eq 0 -or -not (Test-Path -LiteralPath $changedBaseline)) {
  throw "Baseline failed to detect changed credential values"
}
$changedBaselineData = Get-Content -Raw $changedBaseline | ConvertFrom-Json
if ($changedBaselineData.summary.suppressed -ne 10 -or
    $changedBaselineData.summary.new_findings -ne 2) {
  throw "Changed-value baseline summary is invalid"
}

$verificationJson = Join-Path $tmpDir "sample.verification.json"
moon run cmd/main -- verify (Join-Path $tmpDir "sample.safe.har") `
  --format json `
  --report $verificationJson
if ($LASTEXITCODE -ne 0) {
  throw "Verification failed for a sanitized trace"
}

$verificationSarif = Join-Path $tmpDir "sample.verification.sarif"
moon run cmd/main -- verify (Join-Path $tmpDir "sample.safe.har") `
  --format sarif `
  --report $verificationSarif
if ($LASTEXITCODE -ne 0) {
  throw "SARIF verification failed for a sanitized trace"
}

$comparisonJson = Join-Path $tmpDir "comparison.json"
$comparisonReport = Join-Path $tmpDir "comparison.md"
$comparisonHtml = Join-Path $tmpDir "comparison.html"
moon run cmd/main -- compare `
  examples/compare-baseline.har `
  examples/compare-candidate.har `
  --format json `
  --report $comparisonJson
if ($LASTEXITCODE -ne 0) {
  throw "Comparison failed"
}
moon run cmd/main -- compare `
  examples/compare-baseline.har `
  examples/compare-candidate.har `
  --report $comparisonReport
if ($LASTEXITCODE -ne 0) {
  throw "Text comparison failed"
}
moon run cmd/main -- compare `
  examples/compare-baseline.har `
  examples/compare-candidate.har `
  --format html `
  --max-changes 2 `
  --report $comparisonHtml
if ($LASTEXITCODE -ne 0) {
  throw "HTML comparison failed"
}

$pageSafe = Join-Path $tmpDir "checkout.safe.har"
$pageReport = Join-Path $tmpDir "checkout.report.md"
moon run cmd/main -- redact examples/multi-page.har `
  --page page_checkout `
  --out $pageSafe `
  --report $pageReport

$demoDir = Join-Path $tmpDir "demo"
moon run cmd/main -- demo --out-dir $demoDir
if ($LASTEXITCODE -ne 0) {
  throw "Reproducible demo failed"
}

$bundleInput = Join-Path $tmpDir "bundle-input"
$bundleOutput = Join-Path $tmpDir "bundle-output"
New-Item -ItemType Directory -Force -Path $bundleInput | Out-Null
Copy-Item -LiteralPath "examples/sample.har" -Destination (Join-Path $bundleInput "sample.har") -Force
Copy-Item -LiteralPath "examples/multi-page.har" -Destination (Join-Path $bundleInput "multi.har") -Force
moon run cmd/main -- bundle $bundleInput --out-dir $bundleOutput
if ($LASTEXITCODE -ne 0) {
  throw "Bundle command failed"
}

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
  (Join-Path $tmpDir "sample.report.md"),
  (Join-Path $tmpDir "sample.receipt.json"),
  $dropSafe,
  $dropReport,
  $dropReceipt,
  $keyedSafe,
  $keyedReport,
  $keyedReceipt,
  $auditSarif,
  (Join-Path $demoDir "sample.safe.har"),
  (Join-Path $demoDir "sample.report.md"),
  (Join-Path $demoDir "sample.receipt.json"),
  (Join-Path $demoDir "sample.audit.sarif"),
  (Join-Path $demoDir "sample.baseline.json"),
  (Join-Path $demoDir "sample.baseline.sarif"),
  (Join-Path $bundleOutput "sample.safe.har"),
  (Join-Path $bundleOutput "sample.report.md"),
  (Join-Path $bundleOutput "sample.receipt.json"),
  (Join-Path $bundleOutput "sample.audit.sarif"),
  $baselinePath,
  $baselineAudit,
  $baselineSarif
)

foreach ($value in $forbidden) {
  $match = Select-String -LiteralPath $files -Pattern $value -SimpleMatch
  if ($match) {
    throw "Sensitive sample value remained after redaction: $value"
  }
}

$customForbidden = @(
  "custom-header-secret",
  "custom-query-secret",
  "account-secret",
  "builtin-secret"
)

$customFiles = @(
  (Join-Path $tmpDir "custom-rules.safe.har"),
  (Join-Path $tmpDir "custom-rules.report.md")
)

foreach ($value in $customForbidden) {
  $match = Select-String -LiteralPath $customFiles -Pattern $value -SimpleMatch
  if ($match) {
    throw "Custom rule failed to redact: $value"
  }
}

$customSafe = Join-Path $tmpDir "custom-rules.safe.har"
foreach ($value in @("public-token", "trace-123", "trace-body", "trace-response")) {
  if (-not (Select-String -LiteralPath $customSafe -Pattern $value -SimpleMatch)) {
    throw "Allowlisted value was unexpectedly removed: $value"
  }
}

$audit = Get-Content -Raw $auditJson | ConvertFrom-Json
if ($audit.schema_version -ne 1) {
  throw "JSON audit schema_version is invalid"
}
if ($audit.clean -ne $false) {
  throw "JSON audit clean flag is invalid"
}
if ($audit.summary.findings -ne 12 -or $audit.summary.redactions -ne 12) {
  throw "JSON audit summary is invalid"
}

$html = Get-Content -Raw $auditHtml
if (-not $html.Contains("<!doctype html>")) {
  throw "HTML audit doctype is missing"
}
if (-not $html.Contains("Showing 2 of 12 findings")) {
  throw "HTML finding limit was not applied"
}
if (-not $html.Contains("Content-Security-Policy")) {
  throw "HTML CSP is missing"
}
foreach ($value in $forbidden) {
  if ($html.Contains($value)) {
    throw "Sensitive sample value remained in HTML audit: $value"
  }
}

$sarif = Get-Content -Raw $auditSarif | ConvertFrom-Json
if ($sarif.version -ne "2.1.0" -or
    $sarif.runs.Count -ne 1 -or
    $sarif.runs[0].tool.driver.name -ne "TraceVeil" -or
    $sarif.runs[0].tool.driver.semanticVersion -ne "0.15.0" -or
    $sarif.runs[0].tool.driver.rules.Count -ne 10 -or
    $sarif.runs[0].results.Count -ne 12 -or
    $sarif.runs[0].properties.clean -ne $false) {
  throw "SARIF audit document is invalid"
}
$ruleIds = @($sarif.runs[0].tool.driver.rules | ForEach-Object id)
foreach ($result in $sarif.runs[0].results) {
  if ($ruleIds -notcontains $result.ruleId -or
      $result.locations.Count -ne 1 -or
      [string]::IsNullOrEmpty($result.partialFingerprints.'traceveil/v1')) {
    throw "SARIF result metadata is invalid"
  }
}

$pageText = Get-Content -Raw $pageSafe
if (-not $pageText.Contains("page_checkout")) {
  throw "Page selection removed the requested page"
}
foreach ($value in @("page_admin", "Admin console", "admin-secret", "admin_page")) {
  if ($pageText.Contains($value)) {
    throw "Page selection left unrelated content: $value"
  }
}
if (-not (Get-Content -Raw $pageReport).Contains("Selection: ``page: page_checkout``")) {
  throw "Page selection metadata is missing from the report"
}

$verification = Get-Content -Raw $verificationJson | ConvertFrom-Json
if ($verification.clean -ne $true -or $verification.summary.findings -ne 0) {
  throw "Verification report is not clean"
}

$verificationSarifData = Get-Content -Raw $verificationSarif | ConvertFrom-Json
if ($verificationSarifData.version -ne "2.1.0" -or
    $verificationSarifData.runs[0].results.Count -ne 0 -or
    $verificationSarifData.runs[0].properties.clean -ne $true) {
  throw "SARIF verification document is invalid"
}

$receipt = Get-Content -Raw (Join-Path $tmpDir "sample.receipt.json") | ConvertFrom-Json
$sourceHash = (Get-FileHash -LiteralPath "examples/sample.har" -Algorithm SHA256).Hash.ToLowerInvariant()
$outputHash = (Get-FileHash -LiteralPath (Join-Path $tmpDir "sample.safe.har") -Algorithm SHA256).Hash.ToLowerInvariant()
if ($receipt.verified -ne $true -or
    $receipt.source.sha256 -ne $sourceHash -or
    $receipt.output.sha256 -ne $outputHash) {
  throw "Redaction receipt digests are invalid"
}

$dropReceiptData = Get-Content -Raw $dropReceipt | ConvertFrom-Json
if ($dropReceiptData.verified -ne $true -or
    $dropReceiptData.policy.body_policy -ne "drop" -or
    -not (Get-Content -Raw $dropSafe).Contains("[REDACTED:body]")) {
  throw "Drop-policy receipt or sanitized body is invalid"
}

$keyedReceiptData = Get-Content -Raw $keyedReceipt | ConvertFrom-Json
if ($keyedReceiptData.verified -ne $true -or
    $keyedReceiptData.policy.marker_mode -ne "hmac-sha256" -or
    $keyedReceiptData.policy.fingerprint_length -ne 16 -or
    -not ((Get-Content -Raw $keyedSafe) -match '\[REDACTED:authorization:[0-9a-f]{16}\]')) {
  throw "HMAC-keyed receipt or markers are invalid"
}
foreach ($keyedFile in @($keyedSafe, $keyedReport, $keyedReceipt)) {
  if ((Get-Content -Raw $keyedFile).Contains($smokeKey)) {
    throw "HMAC key leaked into output: $keyedFile"
  }
}

$demoManifestPath = Join-Path $demoDir "demo.manifest.json"
$demoManifest = Get-Content -Raw $demoManifestPath | ConvertFrom-Json
if ($demoManifest.schema_version -ne 1 -or
    $demoManifest.tool.version -ne "0.15.0" -or
    $demoManifest.inputs.Count -ne 3 -or
    $demoManifest.summary.artifacts -ne 10 -or
    $demoManifest.summary.findings -ne 12 -or
    $demoManifest.summary.verified -ne $true -or
    $demoManifest.summary.baseline_fingerprints -ne 12 -or
    $demoManifest.summary.comparison_changes -ne 4) {
  throw "Demo manifest summary is invalid"
}
foreach ($artifact in $demoManifest.artifacts) {
  $artifactPath = Join-Path $demoDir $artifact.name
  if (-not (Test-Path -LiteralPath $artifactPath)) {
    throw "Demo artifact is missing: $($artifact.name)"
  }
  $actualHash = (Get-FileHash -LiteralPath $artifactPath -Algorithm SHA256).Hash.ToLowerInvariant()
  if ($actualHash -ne $artifact.sha256) {
    throw "Demo artifact digest mismatch: $($artifact.name)"
  }
}

$bundleManifestPath = Join-Path $bundleOutput "bundle.manifest.json"
$bundleManifest = Get-Content -Raw $bundleManifestPath | ConvertFrom-Json
if ($bundleManifest.schema_version -ne 1 -or
    $bundleManifest.tool.version -ne "0.15.0" -or
    $bundleManifest.summary.files -ne 2 -or
    $bundleManifest.summary.entries -ne 4 -or
    $bundleManifest.summary.findings -ne 20 -or
    $bundleManifest.summary.verified -ne $true -or
    $bundleManifest.summary.marker_mode -ne "sha256-prefix") {
  throw "Bundle manifest summary is invalid"
}
foreach ($item in $bundleManifest.files) {
  $safePath = Join-Path $bundleOutput $item.safe_har
  $inputPath = Join-Path $bundleInput $item.input
  if (-not (Test-Path -LiteralPath $safePath) -or
      -not (Test-Path -LiteralPath (Join-Path $bundleOutput $item.report)) -or
      -not (Test-Path -LiteralPath (Join-Path $bundleOutput $item.receipt)) -or
      -not (Test-Path -LiteralPath (Join-Path $bundleOutput $item.sarif))) {
    throw "Bundle artifact is missing: $($item.input)"
  }
  $sourceHash = (Get-FileHash -LiteralPath $inputPath -Algorithm SHA256).Hash.ToLowerInvariant()
  $outputHash = (Get-FileHash -LiteralPath $safePath -Algorithm SHA256).Hash.ToLowerInvariant()
  if ($sourceHash -ne $item.source_sha256 -or $outputHash -ne $item.output_sha256) {
    throw "Bundle digest mismatch: $($item.input)"
  }
}

$badBundleInput = Join-Path $tmpDir "bundle-invalid-input"
$badBundleOutput = Join-Path $tmpDir "bundle-invalid-output"
New-Item -ItemType Directory -Force -Path $badBundleInput | Out-Null
Copy-Item -LiteralPath "examples/sample.har" -Destination (Join-Path $badBundleInput "sample.har") -Force
[IO.File]::WriteAllText((Join-Path $badBundleInput "broken.har"), "{not valid HAR")
if (Test-Path -LiteralPath $badBundleOutput) {
  Remove-Item -LiteralPath $badBundleOutput -Recurse -Force
}
$previousErrorAction = $ErrorActionPreference
$ErrorActionPreference = "Continue"
moon run cmd/main -- bundle $badBundleInput --out-dir $badBundleOutput 2>$null | Out-Null
$badBundleCode = $LASTEXITCODE
$ErrorActionPreference = $previousErrorAction
if ($badBundleCode -eq 0 -or (Test-Path -LiteralPath $badBundleOutput)) {
  throw "Invalid bundle input was accepted or partially written"
}

$missingKeySafe = Join-Path $tmpDir "missing-key.safe.har"
Remove-Item Env:TRACEVEIL_MISSING_KEY -ErrorAction SilentlyContinue
$previousErrorAction = $ErrorActionPreference
$ErrorActionPreference = "Continue"
moon run cmd/main -- redact examples/sample.har `
  --key-env TRACEVEIL_MISSING_KEY `
  --out $missingKeySafe 2>$null | Out-Null
$missingKeyCode = $LASTEXITCODE
$ErrorActionPreference = $previousErrorAction
if ($missingKeyCode -eq 0 -or (Test-Path -LiteralPath $missingKeySafe)) {
  throw "Missing HMAC key was accepted"
}

$comparison = Get-Content -Raw $comparisonJson | ConvertFrom-Json
if ($comparison.summary.changes -ne 4 -or
    $comparison.summary.added -ne 1 -or
    $comparison.summary.removed -ne 1 -or
    $comparison.summary.status_changed -ne 1 -or
    $comparison.summary.duration_changed -ne 1) {
  throw "Comparison summary is invalid"
}
$comparisonText = Get-Content -Raw $comparisonReport
if ($comparisonText.Contains("baseline-demo-token") -or
    $comparisonText.Contains("candidate-demo-token")) {
  throw "Comparison report exposed a query token"
}
$comparisonHtmlText = Get-Content -Raw $comparisonHtml
if (-not $comparisonHtmlText.Contains("Showing 2 of 4 changes")) {
  throw "HTML comparison limit was not applied"
}
if (-not $comparisonHtmlText.Contains("Content-Security-Policy")) {
  throw "HTML comparison CSP is missing"
}
if ($comparisonHtmlText.Contains("baseline-demo-token") -or
    $comparisonHtmlText.Contains("candidate-demo-token")) {
  throw "HTML comparison exposed a query token"
}

$previousErrorAction = $ErrorActionPreference
$ErrorActionPreference = "Continue"
moon run cmd/main -- verify examples/sample.har 2>$null | Out-Null
$unsafeVerificationCode = $LASTEXITCODE
$ErrorActionPreference = $previousErrorAction
if ($unsafeVerificationCode -eq 0) {
  throw "Verification accepted an unsafe trace"
}

$unsafeSarif = Join-Path $tmpDir "unsafe.verification.sarif"
$ErrorActionPreference = "Continue"
moon run cmd/main -- verify examples/sample.har `
  --format sarif `
  --report $unsafeSarif 2>$null | Out-Null
$unsafeSarifCode = $LASTEXITCODE
$ErrorActionPreference = $previousErrorAction
if ($unsafeSarifCode -eq 0) {
  throw "SARIF verification accepted an unsafe trace"
}
if (-not (Test-Path -LiteralPath $unsafeSarif)) {
  throw "SARIF verification did not write its failing report"
}
$unsafeSarifData = Get-Content -Raw $unsafeSarif | ConvertFrom-Json
if ($unsafeSarifData.runs[0].results.Count -ne 12 -or
    $unsafeSarifData.runs[0].properties.clean -ne $false) {
  throw "Failing SARIF verification results are invalid"
}
foreach ($value in $forbidden) {
  if ((Get-Content -Raw $unsafeSarif).Contains($value)) {
    throw "Failing SARIF verification exposed a sensitive value: $value"
  }
}

$ErrorActionPreference = "Continue"
moon run cmd/main -- compare `
  examples/compare-baseline.har `
  examples/compare-candidate.har `
  --strict 2>$null | Out-Null
$strictComparisonCode = $LASTEXITCODE
$ErrorActionPreference = $previousErrorAction
if ($strictComparisonCode -eq 0) {
  throw "Strict comparison accepted changed traces"
}

Write-Host "TraceVeil smoke test passed."
