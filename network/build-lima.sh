#!/bin/sh
# Build the Aspis VZ network broker from pinned Lima and gvisor-tap-vsock sources.
set -eu

[ "$#" -eq 1 ] && [ "$(uname -sm)" = 'Darwin arm64' ]
case "$1" in /*) output=$1 ;; *) output="$PWD/$1" ;; esac
[ ! -e "$output" ] && [ ! -L "$output" ]
source_dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
build=$(mktemp -d /tmp/aspis-lima.XXXXXX)
trap 'rm -r "$build"' EXIT

/usr/bin/curl -fsSL --proto '=https' --proto-redir '=https' --retry 2 --max-time 300 \
    -o "$build/go.tgz" 'https://go.dev/dl/go1.26.11.darwin-arm64.tar.gz'
printf '%s  %s\n' e3a42e67a7a8acf450ebada2b074c7ca863000ca514907b7185b45e8f5cdff57 "$build/go.tgz" \
    | /usr/bin/shasum -a 256 -c -
/usr/bin/tar -xzf "$build/go.tgz" -C "$build"

prepare_source() {
    /usr/bin/git clone --quiet --depth 1 --branch "$2" "$1" "$build/$3"
    [ "$(/usr/bin/git -C "$build/$3" rev-parse HEAD)" = "$4" ]
    /usr/bin/git -C "$build/$3" apply --unidiff-zero "$source_dir/$3.patch"
}

prepare_source https://github.com/lima-vm/lima.git v2.2.1 lima 27bc4c4b101e27994e01e36566a0f2091bbca507
prepare_source https://github.com/containers/gvisor-tap-vsock.git v0.8.9 gvisor 9cfc86f66679ef0feed0f20ba1df558fe2bef5c6

cd "$build/lima"
export GOTOOLCHAIN=local GOWORK=off
export CC SDKROOT
CC=$(/usr/bin/xcrun --find clang)
SDKROOT=$(/usr/bin/xcrun --sdk macosx --show-sdk-path)
"$build/go/bin/go" mod edit -replace "github.com/containers/gvisor-tap-vsock=$build/gvisor"
"$build/go/bin/go" build -mod=readonly -trimpath \
    -ldflags '-s -w -X github.com/lima-vm/lima/v2/pkg/version.Version=v2.2.1+aspis.1' \
    -o "$build/limactl" ./cmd/limactl
/usr/bin/codesign -f --entitlements vz.entitlements -s - "$build/limactl"
[ "$("$build/limactl" --version)" = 'limactl version 2.2.1+aspis.1' ]
/usr/bin/install -m 0755 "$build/limactl" "$output"
