#!/bin/sh
# Exercise the service's guest preparation and persistent gateway on a disposable VM.
set -eu

source_dir=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
cd "$source_dir"
lab=$(mktemp -d /tmp/aspis-svc.XXXXXX)
printf 'Service integration logs: %s\n' "$lab"
export COLIMA_HOME="$lab/c" DOCKER_CONFIG="$lab/docker" TMPDIR="$lab/tmp"
unset COLIMA_PROFILE LIMA_HOME DOCKER_CONTEXT DOCKER_HOST
mkdir -m 700 "$COLIMA_HOME" "$DOCKER_CONFIG" "$TMPDIR"
gateway_pid=
proxy_pid=
canary_pid=
lan_canary_pid=

stop_gateway() {
    if [ -n "$gateway_pid" ]; then
        kill "$gateway_pid" 2>/dev/null || true
        wait "$gateway_pid" 2>/dev/null || true
        gateway_pid=
        rm -f "$lab/front.sock"
    fi
}

cleanup() {
    stop_gateway
    rm -f "$lab/github-contents-token"
    colima stop aspis > "$lab/stop-final.log" 2>&1 || true
    for pid in "$proxy_pid" "$canary_pid" "$lan_canary_pid"; do
        if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi
    done
    colima delete aspis --force --data > "$lab/cleanup.log" 2>&1
}
trap 'test_code=$?; cleanup || test_code=1; exit "$test_code"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

swift managed-registry.swift --validate-service-profile jamf/aspis-service.mobileconfig > "$lab/service-policy.json"
python3 - "$lab/service-policy.json" "$lab/policy" "$lab/images" <<'PY'
import json
import sys
from pathlib import Path

policy = json.loads(Path(sys.argv[1]).read_bytes())
Path(sys.argv[2]).write_text("\n".join(policy["registryHosts"]) + "\n")
Path(sys.argv[3]).write_text("\n".join(policy["approvedImages"]) + "\n")
PY
image=$(sed -n '1p' "$lab/images")
second_image=$(sed -n '2p' "$lab/images")
[ -n "$image" ] && [ -n "$second_image" ]
unset ASPIS_PROXY_SOCKET
if [ "${ASPIS_TEST_HOST_ISOLATION:-}" = 1 ]; then
    export ASPIS_PROXY_SOCKET="$lab/egress.sock"
    cat "$lab/policy" > "$lab/egress-hosts"
    printf '%s\n' ports.ubuntu.com download.docker.com >> "$lab/egress-hosts"
    python3 -I network/egress-proxy.py "$ASPIS_PROXY_SOCKET" "$lab/egress-hosts" > "$lab/proxy.log" 2>&1 &
    proxy_pid=$!
fi
cp "$lab/service-policy.json" "$lab/current-policy.json"
cat > "$lab/read-policy" <<'READER'
#!/bin/sh
[ "$#" -eq 1 ] && [ "$1" = --read-service ] || exit 1
exec /bin/cat "$(dirname "$0")/current-policy.json"
READER
chmod 700 "$lab/read-policy"

prepare() {
    if ! sh service/prepare-vm.sh "$lab/policy" "$image" "$second_image" < /dev/null > "$lab/$1.log" 2>&1; then
        tail -n 18 "$lab/$1.log" >&2
        return 1
    fi
}

start_gateway() {
    python3 docker-gateway.py "$lab/front.sock" "$COLIMA_HOME/aspis/docker.sock" "$@" \
        --managed-policy "$lab/read-policy" "$lab/service-policy.json" --service-policy \
        --ownership-dir "$lab" --socket-gid "$(id -g)" > "$lab/gateway.log" 2>&1 &
    gateway_pid=$!
    for count in 1 2 3 4 5; do
        if [ -S "$lab/front.sock" ] && [ "$(stat -f '%Lp' "$lab/front.sock")" = 660 ]; then return 0; fi
        sleep 1
    done
    tail -n 10 "$lab/gateway.log" >&2
    return 1
}

managed() { docker --host "unix://$lab/front.sock" "$@"; }
guest() { colima ssh --profile aspis -- "$@"; }

canary_port() {
    for attempt in 1 2 3 4 5; do
        port=$(awk '/^Serving HTTP/ && $5 == "port" && $6 ~ /^[0-9]+$/ {print $6; exit}' "$1")
        if [ -n "$port" ]; then printf '%s\n' "$port"; return; fi
        sleep 1
    done
    return 1
}

verify_host_isolation() {
    lan_if=$(/sbin/route -n get -inet default | awk '$1 == "interface:" {print $2; exit}')
    lan_ip=$(/usr/sbin/ipconfig getifaddr "$lan_if")
    mkdir "$lab/canary"
    printf '%s\n' 'aspis-test-canary' > "$lab/canary/probe"
    python3 -u -m http.server --bind 127.0.0.1 --directory "$lab/canary" 0 > "$lab/mac-canary.log" 2>&1 &
    canary_pid=$!
    python3 -u -m http.server --bind "$lan_ip" --directory "$lab/canary" 0 > "$lab/lan-canary.log" 2>&1 &
    lan_canary_pid=$!
    loop_port=$(canary_port "$lab/mac-canary.log")
    lan_port=$(canary_port "$lab/lan-canary.log")
    [ "$(curl -fsS --noproxy '*' --max-time 5 "http://127.0.0.1:$loop_port/probe")" = 'aspis-test-canary' ]
    [ "$(curl -fsS --noproxy '*' --max-time 5 "http://$lan_ip:$lan_port/probe")" = 'aspis-test-canary' ]

    # The disposable guest's own rules must play no role in the Mac-side check.
    guest sudo nft delete table inet colima_registry_lab
    for url in "http://192.168.5.2:$loop_port/probe" "http://$lan_ip:$lan_port/probe"; do
        if guest sudo curl -fsS --noproxy '*' --max-time 4 "$url" > "$lab/mac-denied.log" 2>&1; then exit 1; fi
        grep -Eq 'curl: \((7|28)\)' "$lab/mac-denied.log"
    done
    [ "$(guest sudo curl -sS --noproxy '' --proxy http://192.168.5.2:3129 --max-time 12 \
        -o /dev/null -w '%{http_code}' https://registry-1.docker.io/v2/)" = 401 ]
    denied=$(guest sudo curl -fsS --noproxy '' --proxy http://192.168.5.2:3129 --max-time 8 \
        -o /dev/null -w '%{http_connect}' "https://$lan_ip/" 2> "$lab/connect-denied.log" || true)
    [ "$denied" = 403 ]
    guest sudo nft -f /etc/colima-registry-egress.nft
    printf '%s\n' 'The Mac blocked root in the guest from reaching localhost and the Mac LAN address with the guest firewall removed.'
}

prepare prepare-first
printf '%s\n' 'Private Colima VM prepared with Sysbox and registry rules.'
if [ -n "$proxy_pid" ]; then
    cp "$lab/policy" "$lab/egress-hosts"
    verify_host_isolation
fi
start_gateway "$image" "$second_image"

if managed create --pids-limit=-1 "$image" true > "$lab/pid-override-denied.log" 2>&1; then exit 1; fi
grep -Fq 'HostConfig.PidsLimit is disabled' "$lab/pid-override-denied.log"
bounded=$(managed create "$image" sleep 60)
if managed update --pids-limit=-1 "$bounded" > "$lab/resource-update-denied.log" 2>&1; then exit 1; fi
grep -Fq 'Colima gateway:' "$lab/resource-update-denied.log"
# Simulate a container created before the resource limits were applied.
docker --context colima-aspis update --pids-limit=-1 "$bounded" > /dev/null
managed start "$bounded" > /dev/null
pid=$(docker --context colima-aspis inspect --format '{{.State.Pid}}' "$bounded")
colima ssh --profile aspis -- sudo sh -ec '
    path=$(sed -n "s/^0:://p" "/proc/$1/cgroup")
    [ -n "$path" ] && [ "$path" != / ]
    while [ "${path##*/}" != "$2" ] && [ "${path##*/}" != "docker-$2.scope" ]; do
        path=$(dirname "$path")
        [ "$path" != / ] || exit 1
    done
    cd "/sys/fs/cgroup$path"
    [ "$(cat cpu.max)" = "100000 100000" ]
    [ "$(cat memory.max)" = 1073741824 ]
    [ "$(cat memory.swap.max)" = 0 ]
    [ "$(cat pids.max)" = 256 ]
' sh "$pid" "$bounded"
managed rm -f "$bounded" > /dev/null
printf '%s\n' 'Sysbox workload cgroups enforced CPU, memory, swap and process limits.'

set --
for count in 1 2 3 4 5 6; do
    detached=$(managed run -d --pull=never "$image" sleep 60)
    set -- "$@" "$detached"
done
managed rm -f "$@" > /dev/null
printf '%s\n' 'Detached Docker runs released their wait connections.'

if managed create --privileged --env 'ASPIS_TEST_SECRET=aspis-audit-fixture' "$image" true > "$lab/privileged-denied.log" 2>&1; then
    exit 1
fi
grep -Fq 'HostConfig.Privileged is disabled' "$lab/privileged-denied.log"
grep -Fq '"reason": "privileged"' "$lab/gateway.log"
if grep -Fq 'aspis-audit-fixture' "$lab/gateway.log"; then exit 1; fi
cp "$lab/gateway.log" "$lab/endpoint-audit.log"

container=$(managed run -d --pull=never "$image" sh -ec 'cat /proc/self/uid_map; sleep 60')
second_container=$(managed create "$second_image" true)
sleep 1
managed stop --time=1 "$container" > /dev/null
stop_gateway
colima stop aspis > "$lab/stop-first.log" 2>&1

prepare prepare-second
if docker --context colima-aspis pull ghcr.io/containerd/nerdctl:latest > "$lab/registry-denied.log" 2>&1; then exit 1; fi
grep -qi forbidden "$lab/registry-denied.log"
start_gateway "$image" "$second_image"
[ "$(managed ps -aq --no-trunc | LC_ALL=C sort)" = "$(printf '%s\n' "$container" "$second_container" | LC_ALL=C sort)" ]
managed logs "$container" | awk '$1 == 0 && $2 > 0 {ok=1} END {exit !ok}'
printf '%s\n' 'Both approved images and their separate ownership stores survived restart.'

python3 - "$lab/current-policy.json" <<'PY'
import json
import sys
from pathlib import Path

path = Path(sys.argv[1])
policy = json.loads(path.read_bytes())
policy["approvedImages"] = policy["approvedImages"][:1]
path.write_text(json.dumps(policy, sort_keys=True, separators=(",", ":")) + "\n")
PY
if managed ps > "$lab/rotation-denied.log" 2>&1; then exit 1; fi
grep -Fq 'forced policy is unavailable or changed' "$lab/rotation-denied.log"
printf '%s\n' 'The managed gateway rejected requests after the fixture changed only the approved image list.'
stop_gateway
cp "$lab/current-policy.json" "$lab/service-policy.json"
start_gateway "$image"
[ "$(managed ps -aq --no-trunc)" = "$container" ]
if managed start "$second_container" > "$lab/revoked-container.log" 2>&1; then exit 1; fi
grep -Fq 'use a full ID created by your account' "$lab/revoked-container.log"
if managed create "$second_image" true > "$lab/revoked-image.log" 2>&1; then exit 1; fi
grep -Fq 'use an approved image reference by digest' "$lab/revoked-image.log"
docker --context colima-aspis inspect "$second_container" > /dev/null
managed rm "$container" > /dev/null
printf '%s\n' 'Removing one approval hid its existing container and denied new runs, while preserving its VM data.'

stop_gateway
swift managed-registry.swift --validate-service-profile jamf/aspis-repository.mobileconfig > "$lab/service-policy.json"
cp "$lab/service-policy.json" "$lab/current-policy.json"
start_gateway --docker-cli "$(command -v docker)" --repository-prefix docker.io/library/alpine
[ -z "$(managed ps -aq)" ]
repository_container=$(managed run -d "$image" true)
new_approval=$(managed create "$second_image" true)
managed start "$new_approval" > /dev/null
printf '%s\n' 'Repository policy admitted both pinned releases without changing the Jamf fixture.'

for denied in 'docker.io/library/alpine:latest' "${image%%@*}-other@${image#*@}"; do
    if managed create "$denied" true > "$lab/reference-denied.log" 2>&1; then exit 1; fi
    grep -Fq 'use an approved image reference by digest' "$lab/reference-denied.log"
done
stop_gateway
start_gateway --docker-cli "$(command -v docker)" --repository-prefix docker.io/library/alpine
managed inspect "$repository_container" > /dev/null
docker --context colima-aspis image inspect "$image" > /dev/null
colima ssh --profile aspis -- sudo systemctl stop squid
if managed start "$repository_container" > "$lab/cached-start-denied.log" 2>&1; then exit 1; fi
grep -Fq 'approved digest could not be pulled' "$lab/cached-start-denied.log"
if managed create "$image" true > "$lab/cached-create-denied.log" 2>&1; then exit 1; fi
grep -Fq 'approved digest could not be pulled' "$lab/cached-create-denied.log"
printf '%s\n' 'Repository ownership survived restart. A cached image could not be created or started while registry access was down.'

if [ "${ASPIS_TEST_GITHUB_APPROVALS:-}" = 1 ]; then
    stop_gateway
    if [ -n "${ASPIS_TEST_GITHUB_TOKEN_FILE:-}" ]; then
        install -m 600 "$ASPIS_TEST_GITHUB_TOKEN_FILE" "$lab/github-contents-token"
    fi
    swift managed-registry.swift --validate-service-profile jamf/aspis-github-approvals.mobileconfig > "$lab/service-policy.json"
    cp "$lab/service-policy.json" "$lab/current-policy.json"
    start_gateway --docker-cli "$(command -v docker)"
    managed inspect "$repository_container" > /dev/null
    managed start "$repository_container" > /dev/null
    github_container=$(managed create "$second_image" true)
    managed start "$github_container" > /dev/null
    unapproved="${image%%@*}@sha256:$(printf '%064d' 0)"
    if managed create "$unapproved" true > "$lab/github-denied.log" 2>&1; then exit 1; fi
    grep -Fq 'image digest is not in the GitHub approval list' "$lab/github-denied.log"
    printf '%s\n' 'GitHub approved two cached releases during the registry outage and rejected an unlisted digest.'
fi
