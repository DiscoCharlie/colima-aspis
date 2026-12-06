#!/bin/sh
set -eu

usage() {
    printf '%s\n' 'Usage: sh jamf/build-toolchain-pkg.sh OUTPUT.pkg [--sign IDENTITY]' >&2
    exit 2
}

case "$#" in
    1) signing_identity= ;;
    3) [ "$2" = --sign ] && [ -n "$3" ] || usage; signing_identity=$3 ;;
    *) usage ;;
esac
output=$1
source_dir=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
case "$output" in /*.pkg) ;; *.pkg) output="$PWD/$output" ;; *) usage ;; esac
if [ -e "$output" ] || [ -L "$output" ]; then
    printf '%s\n' 'Choose a new output package path.' >&2
    exit 1
fi
if [ "$(/usr/bin/uname -sm)" != 'Darwin arm64' ]; then
    printf '%s\n' 'Build and verify this toolchain package on an Apple Silicon Mac.' >&2
    exit 1
fi

umask 022
stage=$(/usr/bin/mktemp -d /tmp/aspis-toolchain-pkg.XXXXXX)
trap '/bin/rm -r "$stage"' EXIT
app="$stage/root"
/bin/mkdir -p "$app/bin" "$stage/home" "$stage/colima" "$stage/lima" "$stage/docker-cli" "$stage/docker-config"

download() {
    /usr/bin/curl -fsSL --proto '=https' --proto-redir '=https' --retry 2 --max-time 300 \
        -o "$3" "$1"
    printf '%s  %s\n' "$2" "$3" | /usr/bin/shasum -a 256 -c -
}

# Verify bytes against the immutable publisher release digests before extraction.
download 'https://github.com/abiosoft/colima/releases/download/v0.10.3/colima-Darwin-arm64' \
    980ad8bf61a4ca370243f4cb41401a61276dcd2c2502bee7b9b86f9250169f34 "$stage/colima-bin"
download 'https://github.com/lima-vm/lima/releases/download/v2.2.1/lima-2.2.1-Darwin-arm64.tar.gz' \
    9e9eacce88f37e185c346bad73aa6136f738d8cdf8c3bb23cd42b071824bc66e "$stage/lima.tgz"
download 'https://download.docker.com/mac/static/stable/aarch64/docker-cli_29.10.1.tgz' \
    16bb7878c5bf13dd8c25575bcb0328aec7781200e3442e15ddaa20c14f276be9 "$stage/docker.tgz"
download 'https://github.com/astral-sh/python-build-standalone/releases/download/20261201/cpython-3.13.18%2B20261201-aarch64-apple-darwin-install_only.tar.gz' \
    2b0c3a141c5af9ea19383ecfc42fd52158e9ef74cfdaf5a18050534436bf27b1 "$stage/python.tgz"

/usr/bin/tar -xzf "$stage/lima.tgz" --no-same-owner --no-same-permissions -C "$app"
/usr/bin/tar -xzf "$stage/docker.tgz" --no-same-owner --no-same-permissions -C "$stage/docker-cli"
/usr/bin/tar -xzf "$stage/python.tgz" --no-same-owner --no-same-permissions -C "$app"
/usr/bin/install -m 0755 "$stage/colima-bin" "$app/bin/colima"
/usr/bin/install -m 0755 "$stage/docker-cli/bin/docker" "$app/bin/docker"
/bin/rm "$app/bin/limactl"
/bin/sh "$source_dir/network/build-lima.sh" "$app/bin/limactl"
/bin/mkdir -p "$app/share/doc/docker-cli"
/usr/bin/install -m 0644 "$stage/docker-cli/doc/LICENSE" "$app/share/doc/docker-cli/LICENSE"
/bin/ln -s ../python/bin/python3 "$app/bin/python3"
/usr/bin/find "$app" \( -type f -o -type d \) -exec /bin/chmod go-w {} +

isolated_tool() {
    /usr/bin/env -i PATH="$app/bin:/usr/bin:/bin:/usr/sbin:/sbin" LANG=en_US.UTF-8 \
        HOME="$stage/home" COLIMA_HOME="$stage/colima" LIMA_HOME="$stage/lima" \
        DOCKER_CONFIG="$stage/docker-config" "$@"
}

colima_version=$(isolated_tool "$app/bin/colima" version)
lima_version=$(isolated_tool "$app/bin/limactl" --version)
docker_version=$(isolated_tool "$app/bin/docker" --version)
python_version=$(isolated_tool "$app/bin/python3" -I --version)
case "$colima_version" in 'colima version v0.10.3'*) ;; *) printf '%s\n' "$colima_version" >&2; exit 1 ;; esac
[ "$lima_version" = 'limactl version 2.2.1+aspis.1' ]
case "$docker_version" in 'Docker version 29.10.1,'*) ;; *) printf '%s\n' "$docker_version" >&2; exit 1 ;; esac
[ "$python_version" = 'Python 3.13.18' ]
isolated_tool "$app/bin/python3" -I -c 'import ctypes, fcntl, grp, http.client, json, pathlib, pwd, select, socketserver, sqlite3, ssl, sys; assert pathlib.Path(sys.prefix).samefile(sys.argv[1])' "$app/python"
/usr/bin/codesign --verify "$app/bin/limactl"
if ! /usr/bin/codesign -d --xml --entitlements "$stage/lima-entitlements.plist" "$app/bin/limactl"; then
    /usr/bin/codesign -d --entitlements "$stage/lima-entitlements.plist" "$app/bin/limactl"
fi
[ "$(/usr/libexec/PlistBuddy -c 'Print :com.apple.security.virtualization' "$stage/lima-entitlements.plist")" = true ]
printf '%s\n' "$colima_version" "$lima_version" "$docker_version" "$python_version"

set -- --root "$app" --install-location '/Library/Application Support/Aspis/toolchain' \
    --identifier org.example.colima.aspis.toolchain --version 0.2.0 --ownership recommended
if [ -n "$signing_identity" ]; then
    set -- "$@" --sign "$signing_identity"
fi
/usr/bin/pkgbuild "$@" "$output"
