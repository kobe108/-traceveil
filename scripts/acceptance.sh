#!/usr/bin/env sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
cd "$ROOT"

moon fmt --check
moon check -d
moon test
moon build --release

version=$(moon run cmd/main -- --version)
if [ "$version" != "TraceVeil 1.0.0" ]; then
  echo "Unexpected CLI version: $version" >&2
  exit 1
fi
version_number=${version#TraceVeil }
release_binary="_build/native/release/build/cmd/main/main"
if [ ! -f "$release_binary" ]; then
  release_binary="${release_binary}.exe"
fi
if [ "$("$release_binary" --version)" != "$version" ]; then
  echo "Unexpected native binary version" >&2
  exit 1
fi

sh scripts/smoke.sh
moon package

package="_build/publish/kobe108-traceveil-1.0.0.zip"
if [ ! -f "$package" ]; then
  echo "Packaged module is missing: $package" >&2
  exit 1
fi

entries=$(unzip -Z1 "$package")
for required in \
  moon.mod \
  cmd/main/main.mbt \
  types.mbt \
  har.mbt \
  examples/sample.audit.sarif \
  examples/sample.baseline.json \
  examples/sample.baseline.sarif \
  examples/sample.verification.sarif \
  examples/demo.manifest.json \
  docs/ACCEPTANCE.md \
  docs/AI_USAGE.md
do
  if ! printf '%s\n' "$entries" |
    grep -E "(^|/)$required$" >/dev/null
  then
    echo "Package is missing required delivery file: $required" >&2
    exit 1
  fi
done

sh scripts/package-release.sh "$version_number" _build/release-check
(
  cd _build/release-check
  sha256sum -c *.sha256
)

echo "TraceVeil 1.0.0 acceptance passed."
