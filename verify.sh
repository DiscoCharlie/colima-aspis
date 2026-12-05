#!/bin/sh
set -eu

gateway_mode=false
gateway_pid=
hold_gateway=false
host_access=false
host_probe_pid=
managed_reader=
if [ "${1-}" = --hold ]; then
    hold_gateway=true
    shift
fi
if [ "$#" -eq 1 ] && [ "$1" = --host-access ]; then
    host_access=true
    gateway_mode=true
    set -- --registry-policy
elif [ "${1-}" = --gateway ]; then
    gateway_mode=true
    shift
fi
case "$#:${1-}" in
    '0:'|1:--registry-policy|1:--managed-registry-policy) ;;
    *) printf '%s\n' 'Usage: sh verify.sh [--gateway] [--registry-policy|--managed-registry-policy]' '       sh verify.sh --host-access' '       sh verify.sh --hold --gateway --managed-registry-policy' >&2; exit 2 ;;
esac
if [ "$hold_gateway" = true ] && { [ "$gateway_mode" != true ] || [ "${1-}" != --managed-registry-policy ]; }; then
    printf '%s\n' 'Use --hold with --gateway --managed-registry-policy.' >&2
    exit 2
fi

if [ "$(uname -sm)" != 'Darwin arm64' ]; then
    printf '%s\n' 'This profile requires an Apple Silicon Mac.' >&2
    exit 1
fi

source_dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
work=$(mktemp -d /tmp/colima-eci.XXXXXX)
unset COLIMA_PROFILE DOCKER_CONTEXT DOCKER_HOST LIMA_HOME
export COLIMA_HOME="$work/c" DOCKER_CONFIG="$work/docker"
profile=eci
mkdir -p "$COLIMA_HOME/$profile" "$DOCKER_CONFIG"
cp "$source_dir/colima.yaml" "$COLIMA_HOME/$profile/colima.yaml"
printf 'Lab logs: %s\n' "$work"

case "${1-}" in
    --registry-policy)
        swift "$source_dir/managed-registry.swift" --validate-sample "$source_dir/colima-registry.mobileconfig" > "$work/registry-hosts"
        ;;
    --managed-registry-policy)
        managed_reader='/Library/Application Support/Aspis/bin/aspis-managed-registry'
        if [ ! -x "$managed_reader" ]; then
            managed_reader="$work/read-managed-registry"
            swiftc "$source_dir/managed-registry.swift" -o "$managed_reader"
        fi
        "$managed_reader" > "$work/registry-hosts"
        ;;
esac

cleanup() {
    if [ -n "${gateway_pid-}" ]; then
        kill "$gateway_pid" 2>/dev/null || true
        wait "$gateway_pid" 2>/dev/null || true
    fi
    if [ -n "$host_probe_pid" ]; then
        kill "$host_probe_pid" 2>/dev/null || true
        wait "$host_probe_pid" 2>/dev/null || true
    fi
    colima stop "$profile" > "$work/stop.log" 2>&1 || true
    if ! colima delete "$profile" --data --force > "$work/cleanup.log" 2>&1; then
        printf 'Lab cleanup failed. See %s/cleanup.log\n' "$work" >&2
        return 1
    fi
}
trap 'status=$?; cleanup || status=1; exit "$status"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

engine() { docker --context "colima-$profile" "$@"; }
guest() { colima ssh --profile "$profile" -- "$@"; }

if ! colima start "$profile" --template=false --mount=none > "$work/start.log" 2>&1; then
    tail -n 15 "$work/start.log" >&2
    exit 1
fi

package=sysbox-ce_0.7.2.linux_arm64.deb
curl -fsSL --retry 2 --max-time 120 -o "$work/$package" \
    "https://github.com/nestybox/sysbox/releases/download/v0.7.2/$package"
printf '%s  %s\n' b565c1ae4fbd4df4892e771edf121e4308db5b4699402b45768d00cda52ea2e9 "$work/$package" | shasum -a 256 -c
guest sh -c 'cat > "/tmp/$1"' sh "$package" < "$work/$package"
guest sudo env DEBIAN_FRONTEND=noninteractive apt-get -q update > "$work/install.log" 2>&1
guest sudo env DEBIAN_FRONTEND=noninteractive apt-get -qy install "/tmp/$package" >> "$work/install.log" 2>&1
rm -f "$work/$package"

cat "$source_dir/colima.yaml" > "$COLIMA_HOME/$profile/colima.yaml"
cat >> "$COLIMA_HOME/$profile/colima.yaml" <<'YAML'

docker:
  default-runtime: sysbox-runc
  runtimes:
    sysbox-runc:
      path: /usr/bin/sysbox-runc
YAML
if ! colima restart "$profile" > "$work/restart.log" 2>&1; then
    tail -n 15 "$work/restart.log" >&2
    exit 1
fi

engine version --format 'Docker Engine {{.Server.Version}} ({{.Server.Arch}})'
engine info --format 'Image storage: {{.Driver}}'
[ "$(engine info --format '{{.DefaultRuntime}}')" = sysbox-runc ]
guest systemctl is-active --quiet sysbox
guest sh -ec 'mounts=$(findmnt -rn -o FSTYPE); ! printf "%s\n" "$mounts" | grep -Ex "virtiofs|9p|fuse.sshfs"'
printf '%s\n' 'After profile restart, Sysbox is active and is the default runtime. No macOS filesystem shares found.'

image=docker.io/library/alpine@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2
if [ -f "$work/registry-hosts" ]; then
    if [ "$host_access" = true ]; then
        . "$source_dir/verify-host-access.sh"
        start_host_probe
    fi
    # Run before the first pull so the allowed image cannot be served from a local cache.
    guest sudo tee /etc/colima-registry-hosts < "$work/registry-hosts" > /dev/null
    if ! guest sudo sh -s < "$source_dir/registry-policy.sh" > "$work/registry-policy.log" 2>&1; then
        tail -n 20 "$work/registry-policy.log" >&2
        exit 1
    fi
    for service in colima-registry-egress squid docker; do
        guest systemctl is-active --quiet "$service"
    done
    if [ "$host_access" = true ]; then
        verify_host_probe_blocked
    fi
    if [ "$1" = --managed-registry-policy ]; then
        printf '%s\n' 'Applied the forced macOS registry policy to the disposable VM.'
    fi
    if [ "$gateway_mode" = false ]; then
        if [ "$1" = --registry-policy ]; then
            . "$source_dir/verify-registry.sh"
        fi
        exit 0
    fi
fi

if [ "$gateway_mode" = true ]; then
    . "$source_dir/verify-gateway.sh"
    if [ "$hold_gateway" = true ]; then
        printf '%s\n' 'The managed gateway will stay open for the policy-change check. Press Ctrl-C to clean up.'
        printf 'Check from a second terminal with env -u DOCKER_CONTEXT -u DOCKER_HOST docker --host unix://%s ps\n' "$gateway_socket"
        wait "$gateway_pid"
    fi
    exit 0
fi

engine pull "$image" > "$work/pull.log" 2>&1
engine run --rm -d --network=none --name mapping-a "$image" sleep 300 > /dev/null
first=$(engine exec mapping-a awk '$1 == 0 {print $2}' /proc/self/uid_map)
second=$(engine run --rm --network=none "$image" awk '$1 == 0 {print $2}' /proc/self/uid_map)
engine stop mapping-a > /dev/null
[ "$first" -gt 0 ] && [ "$second" -gt 0 ] || exit 1
printf 'Guest UID for root in two simultaneous containers: %s and %s\n' "$first" "$second"

if engine run --rm --network=none --pid=host "$image" true > "$work/host-pid.log" 2>&1; then
    printf '%s\n' 'Host PID sharing unexpectedly succeeded.' >&2
    exit 1
fi
grep -Fq "can't share namespaces [pid] with the host" "$work/host-pid.log"
printf '%s\n' 'Sysbox rejected host PID sharing.'

override=$(engine run --rm --network=none --runtime=runc "$image" awk '$1 == 0 {print $2}' /proc/self/uid_map)
printf 'Guest UID with an explicit runc request: %s\n' "$override"
engine run --rm --network=none \
    --mount type=bind,source=/var/run/docker.sock,target=/probe.sock,readonly \
    "$image" test -S /probe.sock
printf '%s\n' 'Engine allowed an explicit Docker socket bind. The probe made no socket requests.'

printf 'FROM %s\nRUN cat /proc/self/uid_map\n' "$image" | \
    guest docker build --no-cache --network=none --progress=plain - > "$work/buildkit.log" 2>&1
awk '/^#[0-9]+ [0-9.]+ +0 +[0-9]+ +[0-9]+$/ {print "Default BuildKit worker maps root to guest UID " $4; found=1} END {exit !found}' "$work/buildkit.log"
