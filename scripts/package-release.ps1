param(
  [string]$Version = "",
  [string]$OutputDir = "dist"
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Push-Location $root
try {
  if ([string]::IsNullOrWhiteSpace($Version)) {
    $manifest = Get-Content -Raw "moon.mod"
    $match = [regex]::Match($manifest, '(?m)^version\s*=\s*"([^"]+)"')
    if (-not $match.Success) {
      throw "Unable to read the module version from moon.mod"
    }
    $Version = $match.Groups[1].Value
  }

  $sourceBinary = "_build/native/release/build/cmd/main/main.exe"
  if (-not (Test-Path -LiteralPath $sourceBinary)) {
    throw "Release binary is missing: $sourceBinary"
  }

  $platform = if ([Runtime.InteropServices.RuntimeInformation]::IsOSPlatform(
      [Runtime.InteropServices.OSPlatform]::Windows
    )) {
    "windows"
  } elseif ([Runtime.InteropServices.RuntimeInformation]::IsOSPlatform(
      [Runtime.InteropServices.OSPlatform]::Linux
    )) {
    "linux"
  } elseif ([Runtime.InteropServices.RuntimeInformation]::IsOSPlatform(
      [Runtime.InteropServices.OSPlatform]::OSX
    )) {
    "macos"
  } else {
    [Runtime.InteropServices.RuntimeInformation]::OSDescription.ToLowerInvariant()
  }
  $architecture =
    [Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString().ToLowerInvariant()
  $packageName = "traceveil-$Version-$platform-$architecture"
  $outputRoot = Join-Path $root $OutputDir
  $stage = Join-Path $outputRoot $packageName
  $archive = Join-Path $outputRoot "$packageName.tar.gz"
  $checksum = "$archive.sha256"

  if (Test-Path -LiteralPath $stage) {
    Remove-Item -LiteralPath $stage -Recurse -Force
  }
  foreach ($path in @($archive, $checksum)) {
    if (Test-Path -LiteralPath $path) {
      Remove-Item -LiteralPath $path -Force
    }
  }
  New-Item -ItemType Directory -Force -Path (Join-Path $stage "docs") | Out-Null
  Copy-Item -LiteralPath $sourceBinary -Destination (Join-Path $stage "traceveil.exe")
  Copy-Item -LiteralPath "README.md" -Destination $stage
  Copy-Item -LiteralPath "LICENSE" -Destination $stage
  Copy-Item -LiteralPath "docs/application.md" -Destination (Join-Path $stage "docs")
  Copy-Item -LiteralPath "examples" -Destination $stage -Recurse

  $releaseInfo = [ordered]@{
    name = $packageName
    version = $Version
    platform = $platform
    architecture = $architecture
    binary = "traceveil.exe"
    verify = "traceveil.exe --version"
    demo = "traceveil.exe demo --out-dir demo-output"
  } | ConvertTo-Json -Depth 4
  [IO.File]::WriteAllText(
    (Join-Path $stage "release.json"),
    $releaseInfo + "`n",
    (New-Object Text.UTF8Encoding($false))
  )

  & tar.exe -czf $archive -C $outputRoot $packageName
  if ($LASTEXITCODE -ne 0) {
    throw "Unable to create release archive"
  }
  $hash = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant()
  [IO.File]::WriteAllText(
    $checksum,
    "$hash  $packageName.tar.gz`n",
    (New-Object Text.UTF8Encoding($false))
  )
  Write-Output $archive
  Write-Output $checksum
} finally {
  Pop-Location
}
