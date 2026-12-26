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
minimum=$(plutil -extract LSMinimumSystemVersion raw -o - "$plist")
# Check the deployment target of every slice. The application must be
# usable on the advertised minimum, including the CLI and both cores.
check_target() {
    local bin=$1 arch=$2 target
    target=$(xcrun vtool -arch "$arch" -show-build "$bin" | awk '$1 == "minos" {print $2}')
    if ! awk -v got="$target" -v want="$minimum" '
        function version(s, v) {
            split(s, v, "[.]")
            return v[1]*10000 + v[2]*100 + v[3]
        }
        BEGIN {
            valid = "^[0-9]+([.][0-9]+)?([.][0-9]+)?$"
            exit !(got ~ valid && want ~ valid && version(got) <= version(want))
        }'; then
        echo "${bin##*/} ($arch): minos ${target:-unknown}, advertised minimum $minimum" >&2
        return 1
    fi
}
for bin in "$app/Contents/MacOS/HyRoute" "$res/hyroutectl" "$res/hysteria" "$res/xray"; do
    test -x "$bin"
    lipo "$bin" -verify_arch x86_64 arm64
    check_target "$bin" arm64
    check_target "$bin" x86_64
done
"$res/hyroutectl" --help >/dev/null
"$res/xray" version
export HYSTERIA_DISABLE_UPDATE_CHECK=1
"$res/hysteria" version

# Exercise the packaged core with the supervisor from this checkout.
HYROUTE_TEST_HYSTERIA="$res/hysteria" go test ./internal/hysteria \
    -run '^TestBundledGecko$' -count=1 -timeout=120s -v
