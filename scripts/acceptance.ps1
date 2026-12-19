$ErrorActionPreference = "Stop"

function Invoke-Moon {
  & moon @args
  if ($LASTEXITCODE -ne 0) {
    throw "MoonBit command failed: moon $($args -join ' ')"
  }
}

$root = Split-Path -Parent $PSScriptRoot
Push-Location $root
try {
  Invoke-Moon fmt --check
  Invoke-Moon check -d
  Invoke-Moon test
  Invoke-Moon build --release

  $version = (& moon run cmd/main -- --version | Out-String).Trim()
  if ($LASTEXITCODE -ne 0 -or $version -ne "TraceVeil 1.0.0") {
    throw "Unexpected CLI version: $version"
  }
  $releaseBinary = Join-Path $root "_build/native/release/build/cmd/main/main.exe"
  $binaryVersion = (& $releaseBinary --version | Out-String).Trim()
  if ($LASTEXITCODE -ne 0 -or $binaryVersion -ne $version) {
    throw "Unexpected native binary version: $binaryVersion"
  }

  & (Join-Path $PSScriptRoot "smoke.ps1")

  Invoke-Moon package
  $package = Join-Path $root "_build/publish/kobe108-traceveil-1.0.0.zip"
  if (-not (Test-Path -LiteralPath $package)) {
    throw "Packaged module is missing: $package"
  }

  Add-Type -AssemblyName System.IO.Compression.FileSystem
  $archive = [System.IO.Compression.ZipFile]::OpenRead($package)
  try {
    $entries = @($archive.Entries | ForEach-Object FullName)
    foreach ($required in @(
      "moon.mod",
      "cmd/main/main.mbt",
      "types.mbt",
      "har.mbt",
      "examples/sample.audit.sarif",
      "examples/sample.baseline.json",
      "examples/sample.baseline.sarif",
      "examples/sample.verification.sarif",
      "examples/demo.manifest.json",
      "docs/ACCEPTANCE.md",
      "docs/AI_USAGE.md"
    )) {
      if (-not ($entries | Where-Object {
        $_ -eq $required -or $_.EndsWith("/$required")
      })) {
        throw "Package is missing required delivery file: $required"
      }
    }
  } finally {
    $archive.Dispose()
  }

  & (Join-Path $PSScriptRoot "package-release.ps1") `
    -Version "1.0.0" `
    -OutputDir "_build/release-check" | Out-Null
  if ($LASTEXITCODE -ne 0) {
    throw "Native release packaging failed"
  }
  $releaseArchive = Get-ChildItem "_build/release-check" -Filter *.tar.gz |
    Select-Object -First 1
  if ($null -eq $releaseArchive) {
    throw "Native release archive is missing"
  }
  $expectedChecksum = (Get-Content -Raw "$($releaseArchive.FullName).sha256").Split(' ')[0]
  $actualChecksum = (Get-FileHash -LiteralPath $releaseArchive.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
  if ($actualChecksum -ne $expectedChecksum) {
    throw "Native release checksum mismatch"
  }

  Write-Host "TraceVeil 1.0.0 acceptance passed."
} finally {
  Pop-Location
}
