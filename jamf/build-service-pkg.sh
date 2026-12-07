#!/bin/sh
# Build the Aspis service package including the compiled macOS policy reader
# and the static Linux ARM64 Docker Engine AuthZ plugin binary.
set -eu

usage() {
    printf '%s\n' 'Usage: sh jamf/build-service-pkg.sh OUTPUT.pkg [--sign IDENTITY]' >&2
    exit 2
}

case "$#" in
    1) signing_identity= ;;
    3) [ "$2" = --sign ] && [ -n "$3" ] || usage; signing_identity=$3 ;;
    *) usage ;;
esac
output=$1

case "$output" in /*.pkg) ;; *.pkg) output="$PWD/$output" ;; *) usage ;; esac
if [ -e "$output" ] || [ -L "$output" ]; then
    printf '%s\n' 'Choose a new output package path.' >&2
    exit 1
fi
command -v go > /dev/null 2>&1 || {
    printf '%s\n' 'Go (1.22+) is required on PATH to cross-compile the Linux ARM64 aspis-authz binary.' >&2
    exit 1
}

source_dir=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
stage=$(mktemp -d /tmp/aspis-service-pkg.XXXXXX)
trap 'rm -r "$stage"' EXIT
umask 022
app="$stage/root"
mkdir -p "$app/bin" "$app/service"

/usr/bin/install -m 0644 "$source_dir/colima.yaml" "$app/"
/usr/bin/install -m 0644 \
    "$source_dir/service/aspis-service.py" \
    "$source_dir/service/socket-relay.py" \
    "$source_dir/service/prepare-vm.sh" \
    "$source_dir/jamf/org.example.colima.aspis.plist" \
    "$source_dir/jamf/aspis-audit.newsyslog.conf" \
    "$app/service/"

/usr/bin/swiftc -O -target arm64-apple-macos13.0 "$source_dir/policy-reader.swift" \
    -o "$app/bin/aspis-policy-reader"

(
    cd "$source_dir/authz"
    GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' \
        -o "$app/bin/aspis-authz-linux-arm64" .
)
/bin/chmod 0755 "$app/bin/aspis-authz-linux-arm64"
/usr/bin/plutil -lint "$app/service/org.example.colima.aspis.plist"

set -- --root "$app" --install-location '/Library/Application Support/Aspis' \
    --identifier org.example.colima.aspis.service --version 1.0.0 --ownership recommended
if [ -n "$signing_identity" ]; then
    set -- "$@" --sign "$signing_identity"
fi
/usr/bin/pkgbuild "$@" "$output"
