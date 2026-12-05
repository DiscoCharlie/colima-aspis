# Sourced by verify.sh after the disposable guest has applied the policy.
if ! engine pull "$image" > "$work/registry-pull-allowed.log" 2>&1; then
    tail -n 10 "$work/registry-pull-allowed.log" >&2
    guest sudo tail -n 8 /var/log/squid/access.log >&2
    guest sudo tail -n 8 /var/log/squid/cache.log >&2
    guest sudo nft list table inet colima_registry_lab >&2
    guest sudo journalctl -k --grep='colima-registry deny' -n 6 --no-pager >&2
    exit 1
fi
printf '%s\n' 'Docker Hub pull passed through the allowlist.'

blocked=ghcr.io/containerd/nerdctl:latest
if engine pull "$blocked" > "$work/registry-pull-denied.log" 2>&1; then
    printf '%s\n' 'The unlisted registry unexpectedly succeeded.' >&2
    exit 1
fi
grep -qi 'forbidden' "$work/registry-pull-denied.log"
printf '%s\n' 'The proxy denied a GitHub Container Registry pull.'

registry_build() {
    guest env HTTPS_PROXY=http://127.0.0.1:3128 HTTP_PROXY=http://127.0.0.1:3128 NO_PROXY= \
        docker build --pull --network=none --progress=plain -
}

if ! printf 'FROM %s\nRUN true\n' "$image" | registry_build > "$work/registry-build-allowed.log" 2>&1; then
    tail -n 15 "$work/registry-build-allowed.log" >&2
    exit 1
fi
if printf 'FROM %s\n' "$blocked" | registry_build > "$work/registry-build-denied.log" 2>&1; then
    printf '%s\n' 'The build using an unlisted registry unexpectedly succeeded.' >&2
    exit 1
fi
grep -qi 'forbidden' "$work/registry-build-denied.log"
printf '%s\n' 'The default BuildKit worker reached Docker Hub and was denied access to GitHub Container Registry.'

if guest curl -fsS --noproxy '*' --max-time 8 https://registry-1.docker.io/v2/ > "$work/registry-direct.log" 2>&1; then
    printf '%s\n' 'Direct registry access unexpectedly succeeded.' >&2
    exit 1
fi
grep -Eq 'curl: \((7|28)\)' "$work/registry-direct.log"
guest sudo cat /var/log/squid/access.log > "$work/registry-proxy.log"
grep -Eq 'TCP_DENIED/403.*CONNECT ghcr.io:443' "$work/registry-proxy.log"
printf '%s\n' 'The guest firewall rejected a direct HTTPS connection to Docker Hub.'
