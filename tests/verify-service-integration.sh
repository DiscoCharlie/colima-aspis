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
    colima stop aspis > "$lab/stop-final.log" 2>&1 || true
    colima delete aspis --force --data > "$lab/cleanup.log" 2>&1
}
trap 'test_code=$?; cleanup || test_code=1; exit "$test_code"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

swift managed-registry.swift --validate-service-profile jamf/aspis-service.mobileconfig > "$lab/service-policy.json"
image=$(python3 - "$lab/service-policy.json" "$lab/policy" <<'PY'
import json
import sys
from pathlib import Path

policy = json.loads(Path(sys.argv[1]).read_bytes())
Path(sys.argv[2]).write_text("\n".join(policy["registryHosts"]) + "\n")
print(policy["approvedImage"])
PY
)
cp "$lab/service-policy.json" "$lab/current-policy.json"
cat > "$lab/read-policy" <<'READER'
#!/bin/sh
[ "$#" -eq 1 ] && [ "$1" = --read-service ] || exit 1
exec /bin/cat "$(dirname "$0")/current-policy.json"
READER
chmod 700 "$lab/read-policy"

prepare() {
    if ! sh service/prepare-vm.sh "$lab/policy" "$image" < /dev/null > "$lab/$1.log" 2>&1; then
        tail -n 18 "$lab/$1.log" >&2
        return 1
    fi
}

start_gateway() {
    python3 docker-gateway.py "$lab/front.sock" "$COLIMA_HOME/aspis/docker.sock" "$image" \
        --managed-policy "$lab/read-policy" "$lab/service-policy.json" --service-policy \
        --ownership-db "$lab/ownership.sqlite3" --socket-gid "$(id -g)" > "$lab/gateway.log" 2>&1 &
    gateway_pid=$!
    for count in 1 2 3 4 5; do
        if [ -S "$lab/front.sock" ] && [ "$(stat -f '%Lp' "$lab/front.sock")" = 660 ]; then return 0; fi
        sleep 1
    done
    tail -n 10 "$lab/gateway.log" >&2
    return 1
}

managed() { docker --host "unix://$lab/front.sock" "$@"; }

prepare prepare-first
printf '%s\n' 'Private Colima VM prepared with Sysbox and registry rules.'
start_gateway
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
sleep 1
managed stop --time=1 "$container" > /dev/null
stop_gateway
colima stop aspis > "$lab/stop-first.log" 2>&1

prepare prepare-second
if docker --context colima-aspis pull ghcr.io/containerd/nerdctl:latest > "$lab/registry-denied.log" 2>&1; then exit 1; fi
grep -qi forbidden "$lab/registry-denied.log"
start_gateway
[ "$(managed ps -aq --no-trunc)" = "$container" ]
managed logs "$container" | awk '$1 == 0 && $2 > 0 {ok=1} END {exit !ok}'
managed rm "$container" > /dev/null
[ -z "$(managed ps -aq)" ]
printf '%s\n' 'Restart preserved container data and gateway ownership. Registry denial and group socket permissions held.'

python3 - "$lab/current-policy.json" <<'PY'
import json
import sys
from pathlib import Path

path = Path(sys.argv[1])
policy = json.loads(path.read_bytes())
policy["approvedImage"] = policy["approvedImage"].split("@", 1)[0] + "@sha256:" + "b" * 64
path.write_text(json.dumps(policy, sort_keys=True, separators=(",", ":")) + "\n")
PY
if managed ps > "$lab/rotation-denied.log" 2>&1; then exit 1; fi
grep -Fq 'forced policy is unavailable or changed' "$lab/rotation-denied.log"
printf '%s\n' 'The managed gateway rejected requests after the fixture changed only the approved digest.'
