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
  if ($LASTEXITCODE -ne 0 -or $version -ne "TraceVeil 0.10.1") {
    throw "Unexpected CLI version: $version"
  }

  & (Join-Path $PSScriptRoot "smoke.ps1")
  if ($LASTEXITCODE -ne 0) {
    throw "Privacy smoke test failed"
  }

  Invoke-Moon package
  $package = Join-Path $root "_build/publish/kobe108-traceveil-0.10.1.zip"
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
      "examples/sample.audit.sarif"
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

  Write-Host "TraceVeil 0.10.1 acceptance passed."
} finally {
  Pop-Location
}
