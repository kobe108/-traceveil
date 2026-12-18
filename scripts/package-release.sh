#!/usr/bin/env sh
set -eu

version="${1:-}"
output_dir="${2:-dist}"
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
cd "$root"

if [ -z "$version" ]; then
  version=$(sed -n 's/^version = "\(.*\)"/\1/p' moon.mod | head -n 1)
fi
if [ -z "$version" ]; then
  echo "Unable to determine module version" >&2
  exit 1
fi

binary="_build/native/release/build/cmd/main/main"
if [ ! -f "$binary" ]; then
  binary="${binary}.exe"
fi
if [ ! -f "$binary" ]; then
  echo "Release binary is missing: $binary" >&2
  exit 1
fi

case "$(uname -s)" in
  Linux*) platform=linux ;;
  Darwin*) platform=macos ;;
  *) platform=$(printf '%s' "$(uname -s)" | tr '[:upper:]' '[:lower:]') ;;
esac
case "$(uname -m)" in
  x86_64|amd64) architecture=x64 ;;
  aarch64|arm64) architecture=arm64 ;;
  *) architecture=$(uname -m) ;;
esac

package_name="traceveil-$version-$platform-$architecture"
mkdir -p "$output_dir"
output_root=$(CDPATH= cd -- "$output_dir" && pwd)
stage="$output_root/$package_name"
archive="$output_root/$package_name.tar.gz"
checksum="$archive.sha256"

rm -rf "$stage" "$archive" "$checksum"
mkdir -p "$stage/docs"
cp "$binary" "$stage/traceveil"
chmod +x "$stage/traceveil"
cp README.md LICENSE "$stage/"
cp docs/application.md "$stage/docs/"
cp -R examples "$stage/examples"

cat > "$stage/release.json" <<EOF
{
  "name": "$package_name",
  "version": "$version",
  "platform": "$platform",
  "architecture": "$architecture",
  "binary": "traceveil",
  "verify": "./traceveil --version",
  "demo": "./traceveil demo --out-dir demo-output"
}
EOF

tar -czf "$archive" -C "$output_root" "$package_name"
(
  cd "$output_root"
  sha256sum "$package_name.tar.gz" > "$package_name.tar.gz.sha256"
)
echo "$archive"
echo "$checksum"
