#!/bin/sh
# Package checksum-verified STOCK Colima, STOCK Lima, Docker CLI, Python, and
# pre-staged Sysbox CE .deb for Apple Silicon macOS using toolchain-versions.json.
# No forked virtualization binaries are built or patched.
set -eu

usage() {
    printf '%s\n' 'Usage: sh jamf/build-toolchain-pkg.sh OUTPUT.pkg [--sign INSTALLER_ID]' >&2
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

source_dir=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
manifest_src="$source_dir/toolchain-versions.json"
[ -f "$manifest_src" ] || { printf 'Missing %s\n' "$manifest_src" >&2; exit 1; }

read_manifest() {
    python3 -c 'import json, sys; d = json.load(open(sys.argv[1])); print(d[sys.argv[2]][sys.argv[3]])' \
        "$manifest_src" "$1" "$2"
}

COLIMA_VERSION=$(read_manifest colima version)
COLIMA_URL=$(read_manifest colima url)
COLIMA_SHA256=$(read_manifest colima sha256)
LIMA_VERSION=$(read_manifest lima version)
LIMA_URL=$(read_manifest lima url)
LIMA_SHA256=$(read_manifest lima sha256)
DOCKER_CLI_VERSION=$(read_manifest dockerCli version)
DOCKER_CLI_URL=$(read_manifest dockerCli url)
DOCKER_CLI_SHA256=$(read_manifest dockerCli sha256)
PYTHON_VERSION=$(read_manifest python version)
PYTHON_URL=$(read_manifest python url)
PYTHON_SHA256=$(read_manifest python sha256)
SYSBOX_VERSION=$(read_manifest sysbox version)
SYSBOX_FILENAME=$(read_manifest sysbox filename)
SYSBOX_URL=$(read_manifest sysbox url)
SYSBOX_SHA256=$(read_manifest sysbox sha256)

umask 022
stage=$(/usr/bin/mktemp -d /tmp/aspis-toolchain-pkg.XXXXXX)
trap '/bin/rm -rf "$stage"' EXIT
app="$stage/root"
/bin/mkdir -p "$app/bin" "$app/share/sysbox" "$app/share/doc/docker-cli" \
    "$stage/home" "$stage/colima" "$stage/lima" "$stage/docker-cli" "$stage/docker-config"

download() {
    /usr/bin/curl -fsSL --proto '=https' --proto-redir '=https' --retry 2 --max-time 300 \
        -o "$3" "$1"
    printf '%s  %s\n' "$2" "$3" | /usr/bin/shasum -a 256 -c -
}

# Verify upstream publisher release digests before extraction.
download "$COLIMA_URL" "$COLIMA_SHA256" "$stage/colima-bin"
download "$LIMA_URL" "$LIMA_SHA256" "$stage/lima.tgz"
download "$DOCKER_CLI_URL" "$DOCKER_CLI_SHA256" "$stage/docker.tgz"
download "$PYTHON_URL" "$PYTHON_SHA256" "$stage/python.tgz"
download "$SYSBOX_URL" "$SYSBOX_SHA256" "$app/share/sysbox/$SYSBOX_FILENAME"

/usr/bin/tar -xzf "$stage/lima.tgz" --no-same-owner --no-same-permissions -C "$app"
/usr/bin/tar -xzf "$stage/docker.tgz" --no-same-owner --no-same-permissions -C "$stage/docker-cli"
/usr/bin/tar -xzf "$stage/python.tgz" --no-same-owner --no-same-permissions -C "$app"
/usr/bin/install -m 0755 "$stage/colima-bin" "$app/bin/colima"
/usr/bin/install -m 0755 "$stage/docker-cli/bin/docker" "$app/bin/docker"
/usr/bin/install -m 0644 "$stage/docker-cli/doc/LICENSE" "$app/share/doc/docker-cli/LICENSE"
/bin/chmod 0644 "$app/share/sysbox/$SYSBOX_FILENAME"
/bin/ln -s ../python/bin/python3 "$app/bin/python3"

# Verify Apple Silicon architecture on all host binaries.
for bin in "$app/bin/colima" "$app/bin/limactl" "$app/bin/docker" "$app/python/bin/python3"; do
    archs=$(/usr/bin/lipo -archs "$bin")
    case " $archs " in
        *' arm64 '*) ;;
        *) printf 'Binary %s is missing arm64 slice (%s)\n' "$bin" "$archs" >&2; exit 1 ;;
    esac
done

# Verify stock limactl signature and Apple Virtualization entitlement.
/usr/bin/codesign --verify "$app/bin/limactl"
if ! /usr/bin/codesign -d --xml --entitlements "$stage/lima-entitlements.plist" "$app/bin/limactl" 2>/dev/null; then
    /usr/bin/codesign -d --entitlements "$stage/lima-entitlements.plist" "$app/bin/limactl"
fi
[ "$(/usr/libexec/PlistBuddy -c 'Print :com.apple.security.virtualization' "$stage/lima-entitlements.plist")" = true ]

isolated_tool() {
    /usr/bin/env -i PATH="$app/bin:/usr/bin:/bin:/usr/sbin:/sbin" LANG=en_US.UTF-8 \
        HOME="$stage/home" COLIMA_HOME="$stage/colima" LIMA_HOME="$stage/lima" \
        DOCKER_CONFIG="$stage/docker-config" "$@"
}

colima_version=$(isolated_tool "$app/bin/colima" version)
lima_version=$(isolated_tool "$app/bin/limactl" --version)
docker_version=$(isolated_tool "$app/bin/docker" --version)
python_version=$(isolated_tool "$app/bin/python3" -I --version)

case "$colima_version" in "colima version ${COLIMA_VERSION}"*) ;; *) printf '%s\n' "$colima_version" >&2; exit 1 ;; esac
[ "$lima_version" = "limactl version ${LIMA_VERSION}" ]
case "$docker_version" in "Docker version ${DOCKER_CLI_VERSION},"*) ;; *) printf '%s\n' "$docker_version" >&2; exit 1 ;; esac
[ "$python_version" = "Python ${PYTHON_VERSION}" ]

isolated_tool "$app/bin/python3" -I -c 'import ctypes, fcntl, grp, hashlib, json, pathlib, plistlib, pwd, select, socket, stat, subprocess, sys; assert pathlib.Path(sys.prefix).samefile(sys.argv[1])' "$app/python"

# Install pinned manifest for runtime sysbox lookup and toolchain fingerprint tracking.
/usr/bin/install -m 0644 "$manifest_src" "$app/share/toolchain-manifest.json"

/usr/bin/find "$app" \( -type f -o -type d \) -exec /bin/chmod go-w {} +
/usr/bin/xattr -cr "$app" 2>/dev/null || true

export COPYFILE_DISABLE=1
set -- --root "$app" --install-location '/Library/Application Support/Aspis/toolchain' \
    --identifier org.example.colima.aspis.toolchain --version 1.0.0 --ownership recommended
if [ -n "$signing_identity" ]; then
    set -- "$@" --sign "$signing_identity"
fi
/usr/bin/pkgbuild "$@" "$output"

payload=$(/usr/sbin/pkgutil --payload-files "$output")
for expected in \
    ./bin/colima \
    ./bin/limactl \
    ./bin/docker \
    ./bin/python3 \
    "./share/sysbox/${SYSBOX_FILENAME}" \
    ./share/toolchain-manifest.json; do
    printf '%s\n' "$payload" | /usr/bin/grep -Fxq "$expected" || {
        printf 'Package payload is missing expected entry: %s\n' "$expected" >&2
        /bin/rm -f "$output"
        exit 1
    }
done
