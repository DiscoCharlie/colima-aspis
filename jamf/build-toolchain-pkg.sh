#!/bin/sh
# Package checksum-verified STOCK Colima, STOCK Lima, Docker CLI, Python, and
# pre-staged Sysbox CE .deb for Apple Silicon macOS.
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

COLIMA_VERSION='v0.10.3'
COLIMA_SHA256='980ad8bf61a4ca370243f4cb41401a61276dcd2c2502bee7b9b86f9250169f34'
LIMA_VERSION='2.2.1'
LIMA_SHA256='9e9eacce88f37e185c346bad73aa6136f738d8cdf8c3bb23cd42b071824bc66e'
DOCKER_CLI_VERSION='29.10.1'
DOCKER_CLI_SHA256='16bb7878c5bf13dd8c25575bcb0328aec7781200e3442e15ddaa20c14f276be9'
PYTHON_VERSION='3.13.18'
PYTHON_TAG='20261201'
PYTHON_SHA256='2b0c3a141c5af9ea19383ecfc42fd52158e9ef74cfdaf5a18050534436bf27b1'
SYSBOX_VERSION='0.7.2'
SYSBOX_SHA256='b565c1ae4fbd4df4892e771edf121e4308db5b4699402b45768d00cda52ea2e9'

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
download "https://github.com/abiosoft/colima/releases/download/${COLIMA_VERSION}/colima-Darwin-arm64" \
    "$COLIMA_SHA256" "$stage/colima-bin"
download "https://github.com/lima-vm/lima/releases/download/v${LIMA_VERSION}/lima-${LIMA_VERSION}-Darwin-arm64.tar.gz" \
    "$LIMA_SHA256" "$stage/lima.tgz"
download "https://download.docker.com/mac/static/stable/aarch64/docker-cli_${DOCKER_CLI_VERSION}.tgz" \
    "$DOCKER_CLI_SHA256" "$stage/docker.tgz"
download "https://github.com/astral-sh/python-build-standalone/releases/download/${PYTHON_TAG}/cpython-${PYTHON_VERSION}%2B${PYTHON_TAG}-aarch64-apple-darwin-install_only.tar.gz" \
    "$PYTHON_SHA256" "$stage/python.tgz"
download "https://github.com/nestybox/sysbox/releases/download/v${SYSBOX_VERSION}/sysbox-ce_${SYSBOX_VERSION}.linux_arm64.deb" \
    "$SYSBOX_SHA256" "$app/share/sysbox/sysbox-ce_${SYSBOX_VERSION}.linux_arm64.deb"

/usr/bin/tar -xzf "$stage/lima.tgz" --no-same-owner --no-same-permissions -C "$app"
/usr/bin/tar -xzf "$stage/docker.tgz" --no-same-owner --no-same-permissions -C "$stage/docker-cli"
/usr/bin/tar -xzf "$stage/python.tgz" --no-same-owner --no-same-permissions -C "$app"
/usr/bin/install -m 0755 "$stage/colima-bin" "$app/bin/colima"
/usr/bin/install -m 0755 "$stage/docker-cli/bin/docker" "$app/bin/docker"
/usr/bin/install -m 0644 "$stage/docker-cli/doc/LICENSE" "$app/share/doc/docker-cli/LICENSE"
/bin/chmod 0644 "$app/share/sysbox/sysbox-ce_${SYSBOX_VERSION}.linux_arm64.deb"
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

# Record build manifest for auditability.
cat > "$app/share/toolchain-manifest.json" <<JSON
{
  "colima": {"version": "${COLIMA_VERSION}", "sha256": "${COLIMA_SHA256}"},
  "lima": {"version": "${LIMA_VERSION}", "sha256": "${LIMA_SHA256}"},
  "dockerCli": {"version": "${DOCKER_CLI_VERSION}", "sha256": "${DOCKER_CLI_SHA256}"},
  "python": {"version": "${PYTHON_VERSION}", "sha256": "${PYTHON_SHA256}"},
  "sysboxDeb": {"version": "${SYSBOX_VERSION}", "sha256": "${SYSBOX_SHA256}"}
}
JSON
/bin/chmod 0644 "$app/share/toolchain-manifest.json"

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
    "./share/sysbox/sysbox-ce_${SYSBOX_VERSION}.linux_arm64.deb" \
    ./share/toolchain-manifest.json; do
    printf '%s\n' "$payload" | /usr/bin/grep -Fxq "$expected" || {
        printf 'Package payload is missing expected entry: %s\n' "$expected" >&2
        /bin/rm -f "$output"
        exit 1
    }
done
