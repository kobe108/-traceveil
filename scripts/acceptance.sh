#!/usr/bin/env sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
cd "$ROOT"

moon fmt --check
moon check -d
moon test
moon build --release

version=$(moon run cmd/main -- --version)
if [ "$version" != "TraceVeil 0.12.0" ]; then
  echo "Unexpected CLI version: $version" >&2
  exit 1
fi

sh scripts/smoke.sh
moon package

package="_build/publish/kobe108-traceveil-0.12.0.zip"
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
  examples/sample.verification.sarif \
  examples/demo.manifest.json
do
  if ! printf '%s\n' "$entries" |
    grep -E "(^|/)$required$" >/dev/null
  then
    echo "Package is missing required delivery file: $required" >&2
    exit 1
  fi
done

echo "TraceVeil 0.12.0 acceptance passed."
