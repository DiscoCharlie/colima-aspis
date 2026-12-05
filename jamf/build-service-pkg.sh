#!/bin/sh
set -eu

usage() {
    printf '%s\n' 'Usage: sh jamf/build-service-pkg.sh OUTPUT.pkg [--image-file FILE] [--sign IDENTITY]' >&2
    exit 2
}

[ "$#" -ge 1 ] || usage
output=$1
shift
image_file=
signing_identity=
while [ "$#" -gt 0 ]; do
    [ "$#" -ge 2 ] && [ -n "$2" ] || usage
    case "$1" in
        --image-file) [ -z "$image_file" ] || usage; image_file=$2 ;;
        --sign) [ -z "$signing_identity" ] || usage; signing_identity=$2 ;;
        *) usage ;;
    esac
    shift 2
done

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
mkdir -p "$app/bin" "$app/service"
if [ -n "$image_file" ]; then
    pinned_image="$app/service/approved-image"
    if [ ! -f "$image_file" ] || ! /usr/bin/awk '{print}' < "$image_file" > "$pinned_image" ||
        [ "$(/usr/bin/awk 'END {print NR}' < "$pinned_image")" -ne 1 ] ||
        ! LC_ALL=C /usr/bin/grep -Eq '^[a-z0-9][a-z0-9-]*(\.[a-z0-9][a-z0-9-]*)+/[a-z0-9][a-z0-9._/-]*@sha256:[0-9a-f]{64}$' "$pinned_image"; then
        printf '%s\n' 'The image file must contain one fully qualified image reference pinned by SHA-256 digest.' >&2
        exit 1
    fi
fi

/usr/bin/install -m 0644 "$source_dir/docker-gateway.py" "$source_dir/colima.yaml" \
    "$source_dir/registry-policy.sh" "$app/"
/usr/bin/install -m 0644 "$source_dir/service/aspis-service.py" "$source_dir/service/prepare-vm.sh" \
    "$source_dir/jamf/org.example.colima.aspis.plist" "$app/service/"

/usr/bin/swiftc -O -target arm64-apple-macos13.0 "$source_dir/managed-registry.swift" \
    -o "$app/bin/aspis-managed-registry"
/usr/bin/plutil -lint "$app/service/org.example.colima.aspis.plist"

set -- --root "$app" --install-location '/Library/Application Support/Aspis' \
    --identifier org.example.colima.aspis.service --version 0.1.0 --ownership recommended
if [ -n "$signing_identity" ]; then
    set -- "$@" --sign "$signing_identity"
fi
/usr/bin/pkgbuild "$@" "$output"
