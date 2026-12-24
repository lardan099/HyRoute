#!/bin/bash
# Verify a freshly built archive without installing the service or changing routes.
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ $# != 1 || ! -f $1 ]]; then
    echo "Usage: bash scripts/test-macos-bundle.sh dist/HyRoute-<version>-macos-universal.zip" >&2
    exit 2
fi
work=$(mktemp -d "${TMPDIR:-/tmp}/hyroute-bundle.XXXXXX")
trap 'rm -rf "$work"' EXIT
ditto -x -k "$1" "$work"
app="$work/HyRoute.app"
res="$app/Contents/Resources"
plist="$app/Contents/Info.plist"
plutil -lint "$plist"
[[ $(plutil -extract CFBundleExecutable raw -o - "$plist") == HyRoute ]]
[[ $(plutil -extract CFBundleIdentifier raw -o - "$plist") == com.hyroute.app ]]
codesign --verify --deep --strict --verbose=2 "$app"
for bin in "$app/Contents/MacOS/HyRoute" "$res/hyroutectl" "$res/hysteria" "$res/xray"; do
    test -x "$bin"
    lipo "$bin" -verify_arch x86_64 arm64
done
"$res/hyroutectl" --help >/dev/null
"$res/xray" version
export HYSTERIA_DISABLE_UPDATE_CHECK=1
"$res/hysteria" version

# Exercise the packaged core with the supervisor from this checkout.
HYROUTE_TEST_HYSTERIA="$res/hysteria" go test ./internal/hysteria \
    -run '^TestBundledGecko$' -count=1 -timeout=120s -v
