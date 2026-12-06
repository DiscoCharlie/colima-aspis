#!/bin/sh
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

source_dir=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
stage=$(mktemp -d /tmp/aspis-service-pkg.XXXXXX)
trap 'rm -r "$stage"' EXIT
umask 022
app="$stage/root"
mkdir -p "$app/bin" "$app/service" "$app/network"
/usr/bin/install -m 0644 "$source_dir/docker-gateway.py" "$source_dir/colima.yaml" \
    "$source_dir/registry-policy.sh" "$app/"
/usr/bin/install -m 0644 "$source_dir/service/aspis-service.py" "$source_dir/service/prepare-vm.sh" \
    "$source_dir/jamf/org.example.colima.aspis.plist" "$app/service/"
/usr/bin/install -m 0644 "$source_dir/network/egress-proxy.py" "$app/network/"

/usr/bin/swiftc -O -target arm64-apple-macos13.0 "$source_dir/managed-registry.swift" \
    -o "$app/bin/aspis-managed-registry"
/usr/bin/plutil -lint "$app/service/org.example.colima.aspis.plist"

set -- --root "$app" --install-location '/Library/Application Support/Aspis' \
    --identifier org.example.colima.aspis.service --version 0.8.0 --ownership recommended
if [ -n "$signing_identity" ]; then
    set -- "$@" --sign "$signing_identity"
fi
/usr/bin/pkgbuild "$@" "$output"
