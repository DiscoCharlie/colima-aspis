# Sourced by verify.sh for a loopback canary in its disposable lab.
start_host_probe() {
    mkdir "$work/host-canary"
    printf '%s\n' 'colima-loopback-canary' > "$work/host-canary/probe"
    python3 -u -m http.server --bind 127.0.0.1 --directory "$work/host-canary" 0 \
        > "$work/host-canary.log" 2>&1 &
    host_probe_pid=$!

    for attempt in 1 2 3 4 5; do
        host_port=$(awk '/^Serving HTTP/ && $5 == "port" && $6 ~ /^[0-9]+$/ {print $6; exit}' "$work/host-canary.log")
        [ -z "$host_port" ] || break
        sleep 1
    done
    if [ -z "$host_port" ]; then
        tail -n 10 "$work/host-canary.log" >&2
        exit 1
    fi

    host_gateway_ip=$(guest getent ahostsv4 host.lima.internal | awk 'NR == 1 {print $1}')
    [ -n "$host_gateway_ip" ]
    host_probe_url="http://$host_gateway_ip:$host_port/probe"
    [ "$(guest curl -fsS --noproxy '*' --max-time 5 "$host_probe_url")" = 'colima-loopback-canary' ]
    guest sh -ec 'test ! -e "$1" && test -z "${SSH_AUTH_SOCK-}"' sh "$work/host-canary/probe"
    printf '%s\n' 'Before policy, the guest could reach a Mac localhost service. The host canary file and SSH agent socket were absent in the guest.'
}

verify_host_probe_blocked() {
    if guest curl -fsS --noproxy '*' --max-time 5 "$host_probe_url" > "$work/host-canary-denied.log" 2>&1; then
        printf '%s\n' 'The guest unexpectedly reached the Mac localhost canary after policy.' >&2
        exit 1
    fi
    grep -Eq 'curl: \((7|28)\)' "$work/host-canary-denied.log"
    [ "$(curl -fsS --noproxy '*' --max-time 5 "http://127.0.0.1:$host_port/probe")" = 'colima-loopback-canary' ]
    guest sudo nft list table inet colima_registry_lab > "$work/host-canary-firewall.log"
    grep -Eq 'ip daddr .* counter packets [1-9][0-9]* .* reject' "$work/host-canary-firewall.log"
    printf '%s\n' 'The guest firewall blocked the Mac localhost canary while it remained live on the Mac.'
}
