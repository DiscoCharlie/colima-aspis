#!/bin/sh
# Build the hardened Aspis service package:
# - Compiles macOS ARM64 aspis-policy-reader (optionally codesigned with hardened runtime)
# - Verifies zero third-party Go modules, runs go vet + go test -race, and cross-compiles
#   a reproducible static Linux ARM64 aspis-authz binary
# - Emits a root-owned SHA-256 checksum manifest verified at VM provisioning time
# - Strips macOS extended attributes (no AppleDouble ._* files in payload)
set -eu

usage() {
    printf '%s\n' 'Usage: sh jamf/build-service-pkg.sh OUTPUT.pkg [--sign INSTALLER_ID] [--app-sign APP_ID]' >&2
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
    printf '%s\n' 'Build and verify this service package on an Apple Silicon Mac.' >&2
    exit 1
fi
command -v go > /dev/null 2>&1 || {
    printf '%s\n' 'Go (1.22+) is required on PATH to cross-compile the Linux ARM64 aspis-authz binary.' >&2
    exit 1
}

source_dir=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
stage=$(/usr/bin/mktemp -d /tmp/aspis-service-pkg.XXXXXX)
trap '/bin/rm -rf "$stage"' EXIT
umask 022
app="$stage/root"
/bin/mkdir -p "$app/bin" "$app/service"

/usr/bin/install -m 0644 "$source_dir/colima.yaml" "$app/"
/usr/bin/install -m 0644 \
    "$source_dir/service/aspis-service.py" \
    "$source_dir/service/socket-relay.py" \
    "$source_dir/service/prepare-vm.sh" \
    "$source_dir/jamf/org.example.colima.aspis.plist" \
    "$source_dir/jamf/aspis-audit.newsyslog.conf" \
    "$app/service/"

# Compile macOS ARM64 policy reader and verify architecture.
/usr/bin/swiftc -O -target arm64-apple-macos13.0 "$source_dir/policy-reader.swift" \
    -o "$app/bin/aspis-policy-reader"
/bin/chmod 0755 "$app/bin/aspis-policy-reader"
[ "$(/usr/bin/lipo -archs "$app/bin/aspis-policy-reader")" = 'arm64' ]

if [ -n "$app_signing_identity" ]; then
    /usr/bin/codesign --force --options runtime --timestamp \
        --sign "$app_signing_identity" "$app/bin/aspis-policy-reader"
    /usr/bin/codesign --verify --strict --verbose=2 "$app/bin/aspis-policy-reader"
fi

# Verify zero external Go dependencies, lint, test, and build reproducible static Linux ARM64 binary.
(
    cd "$source_dir/authz"
    export GOTOOLCHAIN=local GOWORK=off
    modules=$(go list -m all)
    [ "$(printf '%s\n' "$modules" | /usr/bin/wc -l | /usr/bin/tr -d ' ')" = '1' ] || {
        printf 'Unexpected third-party Go modules:\n%s\n' "$modules" >&2
        exit 1
    }
    go vet ./...
    go test -race ./...
    CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build \
        -mod=readonly -buildvcs=false -trimpath -ldflags='-s -w' \
        -o "$app/bin/aspis-authz-linux-arm64" .
)
/bin/chmod 0755 "$app/bin/aspis-authz-linux-arm64"
authz_file_info=$(/usr/bin/file -b "$app/bin/aspis-authz-linux-arm64")
case "$authz_file_info" in
    *'ELF 64-bit LSB executable, ARM aarch64'*'statically linked'*) ;;
    *)
        printf 'Unexpected aspis-authz binary format: %s\n' "$authz_file_info" >&2
        exit 1
        ;;
esac

/usr/bin/plutil -lint "$app/service/org.example.colima.aspis.plist"

# Generate SHA-256 manifest verified at VM provisioning time.
(
    cd "$app"
    /usr/bin/shasum -a 256 \
        bin/aspis-authz-linux-arm64 \
        bin/aspis-policy-reader \
        colima.yaml \
        service/aspis-service.py \
        service/socket-relay.py \
        service/prepare-vm.sh \
        service/org.example.colima.aspis.plist \
        service/aspis-audit.newsyslog.conf \
        > "$app/service/checksums.sha256"
)
/bin/chmod 0644 "$app/service/checksums.sha256"

# Lock permissions and strip removable extended attributes.
/usr/bin/find "$app" \( -type f -o -type d \) -exec /bin/chmod go-w {} +
/usr/bin/xattr -cr "$app" 2>/dev/null || true

export COPYFILE_DISABLE=1
set -- --root "$app" --install-location '/Library/Application Support/Aspis' \
    --identifier org.example.colima.aspis.service --version 1.0.0 --ownership recommended
if [ -n "$signing_identity" ]; then
    set -- "$@" --sign "$signing_identity"
fi
/usr/bin/pkgbuild "$@" "$output"

# Verify every expected file is present in the built installer payload.
payload=$(/usr/sbin/pkgutil --payload-files "$output")
for expected in \
    ./bin/aspis-authz-linux-arm64 \
    ./bin/aspis-policy-reader \
    ./colima.yaml \
    ./service/aspis-service.py \
    ./service/socket-relay.py \
    ./service/prepare-vm.sh \
    ./service/checksums.sha256 \
    ./service/org.example.colima.aspis.plist \
    ./service/aspis-audit.newsyslog.conf; do
    printf '%s\n' "$payload" | /usr/bin/grep -Fxq "$expected" || {
        printf 'Package payload is missing expected entry: %s\n' "$expected" >&2
        /bin/rm -f "$output"
        exit 1
    }
done
