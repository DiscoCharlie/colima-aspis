# Sourced by verify.sh inside its disposable lab lifecycle.
engine pull "$image" > "$work/pull.log" 2>&1
if [ -f "$work/registry-hosts" ] && [ "${1-}" = --registry-policy ]; then
    if engine pull ghcr.io/containerd/nerdctl:latest > "$work/gateway-preload-denied.log" 2>&1; then
        printf '%s\n' 'The preload registry policy unexpectedly permitted GitHub Container Registry.' >&2
        exit 1
    fi
    grep -qi 'forbidden' "$work/gateway-preload-denied.log"
    printf '%s\n' 'The approved preload and registry denial used the same VM as the gateway.'
fi
outside=$(engine create --network=none --name outside-gateway "$image" true)

gateway_socket="$work/gateway.sock"
start_gateway() {
    exec python3 "$source_dir/docker-gateway.py" "$gateway_socket" "$COLIMA_HOME/$profile/docker.sock" "$image" "$@"
}
if [ -n "$managed_reader" ]; then
    start_gateway --managed-policy "$managed_reader" "$work/registry-hosts" > "$work/gateway.log" 2>&1 &
else
    start_gateway > "$work/gateway.log" 2>&1 &
fi
gateway_pid=$!

managed() { docker --host "unix://$gateway_socket" "$@"; }

attempts=0
until [ -S "$gateway_socket" ]; do
    attempts=$((attempts + 1))
    if [ "$attempts" -ge 15 ] || ! kill -0 "$gateway_pid" 2>/dev/null; then
        tail -n 12 "$work/gateway.log" >&2
        exit 1
    fi
    sleep 1
done

[ -z "$(managed ps -aq)" ]
if [ "$host_access" = true ]; then
    id=$(managed run -d --pull=never --name gateway-test "$image" sh -ec '
        cat /proc/self/uid_map
        command -v wget > /dev/null
        if wget -q -T 4 -O /dev/null "$1"; then exit 1; fi
        printf "%s\n" "The managed container could not reach the Mac canary."
        sleep 60
    ' sh "$host_probe_url")
else
    id=$(managed run -d --pull=never --name gateway-test "$image" sh -ec 'cat /proc/self/uid_map; sleep 60')
fi
[ "$(managed ps -aq --no-trunc)" = "$id" ]
[ "$(managed inspect --format '{{.HostConfig.Runtime}} {{.HostConfig.NetworkMode}} {{.HostConfig.LogConfig.Type}}' "$id")" = 'sysbox-runc none local' ]

expect_denied() {
    label=$1
    shift
    if managed "$@" > "$work/gateway-denied-$label.log" 2>&1; then
        printf 'Gateway accepted a disallowed operation (%s).\n' "$label" >&2
        exit 1
    fi
    grep -Fq 'Colima gateway:' "$work/gateway-denied-$label.log"
}

# Use create-only probes. Even an unexpected acceptance does not run a container.
expect_denied runtime create --runtime=runc "$image" true
expect_denied privileged create --privileged "$image" true
expect_denied pid create --pid=host "$image" true
expect_denied network create --network=host "$image" true
expect_denied device create --device=/dev/null "$image" true
expect_denied socket create --mount type=bind,source=/run/docker.sock,target=/probe.sock "$image" true
expect_denied security-options create --security-opt seccomp=unconfined "$image" true
expect_denied tag create alpine:3.23 true
expect_denied ownership inspect "$outside"
expect_denied apply-start start "$outside"
expect_denied volumes volume ls
expect_denied pull pull "$image"
printf '%s\n' 'The managed endpoint denied unsafe create options, an unapproved image reference and operations outside its managed set.'

managed stop --time=1 "$id" > /dev/null
managed logs "$id" > "$work/gateway-container.log"
if [ "$host_access" = true ]; then
    grep -Fx 'The managed container could not reach the Mac canary.' "$work/gateway-container.log"
fi
uid=$(awk '$1 == 0 {print $2}' "$work/gateway-container.log")
[ "$uid" -gt 0 ]
managed rm "$id" > /dev/null
[ -z "$(managed ps -aq)" ]
[ "$(engine inspect --format '{{.State.Status}}' "$outside")" = created ]
printf 'The Docker CLI created, listed, inspected, stopped, read logs and removed a managed container. Guest UID for root was %s.\n' "$uid"
