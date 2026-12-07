#!/bin/sh
set -eu

usage() {
    printf '%s\n' 'Usage: sh jamf/build-policy-reader-pkg.sh OUTPUT.pkg [--sign INSTALLER_ID] [--app-sign APP_ID]' >&2
    exit 2
}

[ "$#" -ge 1 ] || usage
output=$1
shift
signing_identity=
app_signing_identity=

while [ "$#" -gt 0 ]; do
    case "$1" in
        --sign)
            [ "$#" -ge 2 ] && [ -n "$2" ] || usage
            signing_identity=$2
            shift 2
            ;;
        --app-sign)
            [ "$#" -ge 2 ] && [ -n "$2" ] || usage
            app_signing_identity=$2
            shift 2
            ;;
        *)
            usage
            ;;
    esac
done

case "$output" in /*.pkg) ;; *.pkg) output="$PWD/$output" ;; *) usage ;; esac
if [ -e "$output" ] || [ -L "$output" ]; then
    printf '%s\n' 'Choose a new output package path.' >&2
    exit 1
fi
if [ "$(/usr/bin/uname -sm)" != 'Darwin arm64' ]; then
    printf '%s\n' 'Build and verify this package on an Apple Silicon Mac.' >&2
    exit 1
fi

source_dir=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
staging=$(/usr/bin/mktemp -d /tmp/aspis-reader-pkg.XXXXXX)
trap '/bin/rm -rf "$staging"' EXIT
umask 022
app="$staging/root"
/bin/mkdir -p "$app/bin"

/usr/bin/swiftc -O -target arm64-apple-macos13.0 "$source_dir/policy-reader.swift" \
    -o "$app/bin/aspis-policy-reader"
/bin/chmod 0755 "$app/bin/aspis-policy-reader"
[ "$(/usr/bin/lipo -archs "$app/bin/aspis-policy-reader")" = 'arm64' ]

if [ -n "$app_signing_identity" ]; then
    /usr/bin/codesign --force --options runtime --timestamp \
        --sign "$app_signing_identity" "$app/bin/aspis-policy-reader"
    /usr/bin/codesign --verify --strict --verbose=2 "$app/bin/aspis-policy-reader"
fi

/usr/bin/find "$app" \( -type f -o -type d \) -exec /bin/chmod go-w {} +
/usr/bin/xattr -cr "$app" 2>/dev/null || true

export COPYFILE_DISABLE=1
set -- --root "$app" --install-location '/Library/Application Support/Aspis' \
    --identifier org.example.colima.aspis.policy-reader --version 1.0.0 --ownership recommended
if [ -n "$signing_identity" ]; then
    set -- "$@" --sign "$signing_identity"
fi
/usr/bin/pkgbuild "$@" "$output"

/usr/sbin/pkgutil --payload-files "$output" | /usr/bin/grep -Fxq './bin/aspis-policy-reader' || {
    printf '%s\n' 'Package payload is missing ./bin/aspis-policy-reader' >&2
    /bin/rm -f "$output"
    exit 1
}
