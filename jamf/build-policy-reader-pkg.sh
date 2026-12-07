#!/bin/sh
set -eu

if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
    printf '%s\n' 'Usage: sh jamf/build-policy-reader-pkg.sh OUTPUT.pkg [INSTALLER_SIGNING_IDENTITY]' >&2
    exit 2
fi
output=$1
signing_identity=${2-}
case "$output" in /*) ;; *) output="$PWD/$output" ;; esac
if [ -e "$output" ] || [ -L "$output" ]; then
    printf '%s\n' 'Choose a new output package path.' >&2
    exit 1
fi

source_dir=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
staging=$(mktemp -d /tmp/aspis-reader-pkg.XXXXXX)
trap 'rm -r "$staging"' EXIT
umask 022
mkdir -p "$staging/root/bin"

/usr/bin/swiftc -O -target arm64-apple-macos13.0 "$source_dir/policy-reader.swift" \
    -o "$staging/root/bin/aspis-policy-reader"

set -- --root "$staging/root" --install-location '/Library/Application Support/Aspis' \
    --identifier org.example.colima.aspis.policy-reader --version 1.0.0 --ownership recommended
if [ -n "$signing_identity" ]; then
    set -- "$@" --sign "$signing_identity"
fi
/usr/bin/pkgbuild "$@" "$output"
