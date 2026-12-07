#!/bin/sh
# Package checksum-verified STOCK Colima, STOCK Lima, Docker CLI, and Python
# for Apple Silicon macOS. No forked virtualization binaries are built or patched.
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

# Verify upstream publisher release digests before extraction.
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
printf '%s\n' "$colima_version" "$lima_version" "$docker_version" "$python_version"

set -- --root "$app" --install-location '/Library/Application Support/Aspis/toolchain' \
    --identifier org.example.colima.aspis.toolchain --version 1.0.0 --ownership recommended
if [ -n "$signing_identity" ]; then
    set -- "$@" --sign "$signing_identity"
fi
/usr/bin/pkgbuild "$@" "$output"
