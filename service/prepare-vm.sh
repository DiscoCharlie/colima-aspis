#!/bin/sh
# Provision and harden the stock Colima VM for Aspis.
# Invoked only by the _aspis LaunchDaemon supervisor with private Colima state.
set -eu

[ "$#" -eq 4 ] || {
    printf '%s\n' 'Usage: prepare-vm.sh POLICY_JSON WORKSPACE_ROOT TOOLCHAIN_FP VM_STATE_OUT' >&2
    exit 2
}

policy_json=$1
workspace_root=$2
toolchain_fp=$3
vm_state_out=$4

source_dir=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
authz_bin="$source_dir/bin/aspis-authz-linux-arm64"
checksum_manifest="$source_dir/service/checksums.sha256"
[ -f "$authz_bin" ] || { printf '%s\n' "Missing Linux ARM64 AuthZ binary: $authz_bin" >&2; exit 1; }

# Verify installed service integrity against the packaged SHA-256 manifest when present.
if [ -f "$checksum_manifest" ]; then
    (cd "$source_dir" && /usr/bin/shasum -a 256 -c "$checksum_manifest" > /dev/null)
fi

profile_dir="$COLIMA_HOME/aspis"
profile_config="$profile_dir/colima.yaml"

# Resolve pinned Sysbox CE metadata from the installed toolchain manifest (or repo manifest).
toolchain_manifest="$source_dir/toolchain/share/toolchain-manifest.json"
if [ ! -f "$toolchain_manifest" ] && [ -f "$source_dir/toolchain-versions.json" ]; then
    toolchain_manifest="$source_dir/toolchain-versions.json"
fi
if [ -f "$toolchain_manifest" ]; then
    sysbox_deb=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["sysbox"]["filename"])' "$toolchain_manifest")
    sysbox_url=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["sysbox"]["url"])' "$toolchain_manifest")
    sysbox_sha256=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["sysbox"]["sha256"])' "$toolchain_manifest")
else
    sysbox_deb='sysbox-ce_0.7.2.linux_arm64.deb'
    sysbox_url="https://github.com/nestybox/sysbox/releases/download/v0.7.2/${sysbox_deb}"
    sysbox_sha256='b565c1ae4fbd4df4892e771edf121e4308db5b4699402b45768d00cda52ea2e9'
fi
prestaged_sysbox="$source_dir/toolchain/share/sysbox/$sysbox_deb"

vm_cpus=${ASPIS_VM_CPUS:-4}
vm_memory_gib=${ASPIS_VM_MEMORY_GIB:-8}
vm_disk_gib=${ASPIS_VM_DISK_GIB:-60}

guest() { colima ssh --profile aspis -- "$@"; }

write_colima_config() {
    include_docker_hardening=$1
    mkdir -p "$profile_dir"
    cat > "$profile_config.new" <<YAML
arch: aarch64
vmType: vz
mountType: virtiofs
cpu: $vm_cpus
memory: $vm_memory_gib
disk: $vm_disk_gib
rootDisk: 20
runtime: docker
autoActivate: false
sshConfig: false
forwardAgent: false
network:
  address: false
mounts:
  - location: "$workspace_root"
    writable: true
YAML
    if [ "$include_docker_hardening" = "true" ]; then
        cat >> "$profile_config.new" <<'YAML'
docker:
  default-runtime: sysbox-runc
  authorization-plugins:
    - aspis-authz
  features:
    buildkit: true
  runtimes:
    sysbox-runc:
      path: /usr/bin/sysbox-runc
YAML
    fi
    mv "$profile_config.new" "$profile_config"
}

if [ ! -f "$profile_dir/aspis-runtime-ready" ]; then
    write_colima_config false
else
    write_colima_config true
fi

colima start aspis --template=false --activate=false --ssh-config=false --ssh-agent=false

# Install checksum-pinned Sysbox CE, nftables, and guest OS updates on first VM boot.
if [ ! -f "$profile_dir/aspis-runtime-ready" ]; then
    if [ -f "$prestaged_sysbox" ] && [ ! -L "$prestaged_sysbox" ]; then
        deb_source=$prestaged_sysbox
    else
        deb_source=$(mktemp "$TMPDIR/sysbox.XXXXXX")
        trap 'rm -f "$deb_source"' EXIT
        /usr/bin/curl -fsSL --proto '=https' --proto-redir '=https' --retry 2 --max-time 120 -o "$deb_source" \
            "$sysbox_url"
    fi
    printf '%s  %s\n' "$sysbox_sha256" "$deb_source" | /usr/bin/shasum -a 256 -c -
    guest sh -c 'cat > "/tmp/$1"' sh "$sysbox_deb" < "$deb_source"
    guest sudo env DEBIAN_FRONTEND=noninteractive apt-get -q update
    guest sudo env DEBIAN_FRONTEND=noninteractive apt-get -qy -o Dpkg::Options::=--force-confold upgrade
    guest sudo env DEBIAN_FRONTEND=noninteractive apt-get -qy install nftables "/tmp/$sysbox_deb"
    guest rm -f "/tmp/$sysbox_deb"

    write_colima_config true
    : > "$profile_dir/aspis-runtime-ready"
fi

# Create dedicated unprivileged guest account for aspis-authz so nftables can distinguish
# daemon-proxy registry pulls from containers and BuildKit RUN steps.
guest sudo sh -eu -c '
if ! id -u aspis-authz > /dev/null 2>&1; then
    useradd --system --no-create-home --shell /usr/sbin/nologin aspis-authz
fi
install -d -m 0750 -o root -g aspis-authz /etc/aspis
install -d -m 0750 -o aspis-authz -g root /run/docker/plugins
'

# Install or update the static Go aspis-authz plugin binary and forced policy inside the VM.
guest sudo sh -c 'cat > /usr/local/bin/aspis-authz.new && chown root:root /usr/local/bin/aspis-authz.new && chmod 0755 /usr/local/bin/aspis-authz.new && mv /usr/local/bin/aspis-authz.new /usr/local/bin/aspis-authz' < "$authz_bin"
guest sudo sh -c 'cat > /etc/aspis/policy.json.new && chown root:aspis-authz /etc/aspis/policy.json.new && chmod 0640 /etc/aspis/policy.json.new && mv /etc/aspis/policy.json.new /etc/aspis/policy.json' < "$policy_json"

# Install systemd unit for aspis-authz (starts before docker.service under unprivileged account).
# CAP_DAC_READ_SEARCH allows read-only lstat/symlink inspection of 0700 directories inside
# ~/workspace without granting root privileges or write access.
guest sudo tee /etc/systemd/system/aspis-authz.service > /dev/null <<'UNIT'
[Unit]
Description=Aspis Docker Engine Authorization Plugin
Before=docker.service
After=local-fs.target network-online.target

[Service]
Type=simple
User=aspis-authz
Group=aspis-authz
AmbientCapabilities=CAP_DAC_READ_SEARCH
CapabilityBoundingSet=CAP_DAC_READ_SEARCH
StateDirectory=aspis-authz
StateDirectoryMode=0700
ExecStart=/usr/local/bin/aspis-authz -policy /etc/aspis/policy.json -socket /run/docker/plugins/aspis-authz.sock -proxy-addr 127.0.0.1:3128 -state /var/lib/aspis-authz/containers.json
Restart=always
RestartSec=2
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/run/docker/plugins /var/lib/aspis-authz
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
UNIT

# Install guest nftables egress guard blocking containers and guest workloads (including
# BuildKit RUN steps) from reaching Mac localhost (host gateway), link-local/metadata,
# and private Mac/corporate LAN ranges, while keeping container bridge networking and
# public internet access working.
guest sudo sh -eu -c '
if ! command -v nft > /dev/null 2>&1; then
    DEBIAN_FRONTEND=noninteractive apt-get -qy install nftables
fi
authz_uid=$(id -u aspis-authz)
host_gateway=$(ip -4 route show default | awk "\$2 == \"via\" {print \$3; exit}")
[ -n "$host_gateway" ]
resolver_file=/etc/resolv.conf
if [ -r /run/systemd/resolve/resolv.conf ]; then
    resolver_file=/run/systemd/resolve/resolv.conf
fi
dns_ips=$(
    {
        printf "%s\n" "$host_gateway"
        awk "\$1 == \"nameserver\" && \$2 ~ /^[0-9]+(\.[0-9]+){3}\$/ && \$2 !~ /^127\./ {print \$2}" "$resolver_file"
    } | sort -u
)
dns_count=$(printf "%s\n" "$dns_ips" | grep -c .)
if [ "$dns_count" -eq 1 ]; then
    dns_target=$(printf "%s\n" "$dns_ips" | head -n 1)
    dns_rule="meta l4proto { udp, tcp } ip daddr $dns_target th dport 53 accept"
else
    dns_list=$(printf "%s\n" "$dns_ips" | paste -sd "," - | sed "s/,/, /g")
    dns_rule="meta l4proto { udp, tcp } ip daddr { $dns_list } th dport 53 accept"
fi

cat > /etc/aspis/egress-guard.nft <<RULES
table inet aspis_egress_guard {
    chain output {
        type filter hook output priority -10; policy accept;
        oifname "lo" accept
        oifname "docker0" accept
        oifname "br-*" accept
        ct state established,related accept
        $dns_rule
        ip daddr $host_gateway limit rate 4/second log prefix "aspis-egress-deny-hostgw "
        ip daddr $host_gateway counter reject
        ip daddr 169.254.0.0/16 counter reject
        ip6 daddr fe80::/10 counter reject
        meta skuid $authz_uid tcp dport 443 accept
        ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10 } limit rate 4/second log prefix "aspis-egress-deny-lan "
        ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10 } counter reject
        ip6 daddr fc00::/7 counter reject
    }

    chain forward {
        type filter hook forward priority -10; policy accept;
        ct state established,related accept
        iifname "docker0" oifname "docker0" accept
        iifname "docker0" oifname "br-*" accept
        iifname "br-*" oifname "docker0" accept
        iifname "br-*" oifname "br-*" accept
        $dns_rule
        ip daddr $host_gateway limit rate 4/second log prefix "aspis-ctr-deny-hostgw "
        ip daddr $host_gateway counter reject
        ip daddr { 127.0.0.0/8, 169.254.0.0/16, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10 } limit rate 4/second log prefix "aspis-ctr-deny-lan "
        ip daddr { 127.0.0.0/8, 169.254.0.0/16, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10 } counter reject
        ip6 daddr { ::1/128, fe80::/10, fc00::/7 } counter reject
    }
}
RULES

nft -c -f /etc/aspis/egress-guard.nft

cat > /etc/systemd/system/aspis-egress-guard.service <<UNIT
[Unit]
Description=Aspis Guest Egress Guard (Blocks Mac Localhost and LAN Access)
Before=docker.service
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f /etc/aspis/egress-guard.nft
ExecReload=/bin/sh -ec "{ printf \"%s\\n\" \"delete table inet aspis_egress_guard\"; cat /etc/aspis/egress-guard.nft; } | /usr/sbin/nft -f -"

[Install]
WantedBy=multi-user.target
UNIT
'

# Wire docker.service to aspis-authz loopback HTTPS CONNECT proxy so BuildKit FROM pulls
# obey DaemonProxyHosts without affecting container networking.
guest sudo mkdir -p /etc/systemd/system/docker.service.d
guest sudo tee /etc/systemd/system/docker.service.d/aspis-authz.conf > /dev/null <<'DROPIN'
[Unit]
Requires=aspis-authz.service aspis-egress-guard.service
After=aspis-authz.service aspis-egress-guard.service

[Service]
Environment="HTTP_PROXY=http://127.0.0.1:3128"
Environment="HTTPS_PROXY=http://127.0.0.1:3128"
Environment="NO_PROXY=localhost,127.0.0.1"
DROPIN

# Enforce sysbox-runc, aspis-authz, and BuildKit without insecure entitlements.
guest sudo sh -eu -c '
cat > /etc/docker/daemon.json <<JSON
{
  "default-runtime": "sysbox-runc",
  "authorization-plugins": ["aspis-authz"],
  "features": {
    "buildkit": true
  },
  "builder": {
    "gc": {
      "enabled": true,
      "defaultKeepStorage": "10GB"
    }
  },
  "runtimes": {
    "sysbox-runc": {
      "path": "/usr/bin/sysbox-runc"
    }
  }
}
JSON
systemctl daemon-reload
systemctl enable aspis-egress-guard.service aspis-authz.service
if nft list table inet aspis_egress_guard > /dev/null 2>&1; then
    systemctl reload aspis-egress-guard.service
else
    systemctl start aspis-egress-guard.service
fi
systemctl restart aspis-authz.service
systemctl restart docker.service
'

# Verify guest runtime, AuthZ, BuildKit proxy, nftables guard, and workspace isolation invariants.
guest systemctl is-active --quiet sysbox
guest systemctl is-active --quiet aspis-egress-guard
guest systemctl is-active --quiet aspis-authz
guest systemctl is-active --quiet docker
guest sudo nft list table inet aspis_egress_guard > /dev/null
[ "$(guest docker info --format '{{.DefaultRuntime}}')" = 'sysbox-runc' ]
guest docker info --format '{{json .Plugins.Authorization}}' | grep -q 'aspis-authz'
[ "$(guest docker info --format '{{.HTTPProxy}} {{.HTTPSProxy}}')" = 'http://127.0.0.1:3128 http://127.0.0.1:3128' ]
guest sh -eu -c '
! grep -Eq "security\.insecure|network\.host" /etc/docker/daemon.json
[ "$(stat -c %a /run/docker/plugins/aspis-authz.sock)" = "600" ]
'

# Confirm ONLY the approved workspace mount is shared via virtiofs (never $HOME).
guest sh -eu -c '
expected=$1
mounts=$(findmnt -rn -t virtiofs -o TARGET || true)
[ -n "$mounts" ]
printf "%s\n" "$mounts" | while IFS= read -r target; do
    [ "$target" = "$expected" ] || { printf "Unexpected virtiofs mount: %s\n" "$target" >&2; exit 1; }
done
[ -z "${SSH_AUTH_SOCK:-}" ]
' sh "$workspace_root"

# Stamp vm-state.json for automated lifecycle & patch tracking (preserve createdAt on clean restarts).
colima_ver=$(colima version 2>/dev/null | head -n 1 || printf 'unknown')
lima_ver=$(limactl --version 2>/dev/null | head -n 1 || printf 'unknown')
docker_ver=$(guest docker version --format '{{.Server.Version}}' 2>/dev/null || printf 'unknown')
sysbox_ver=$(guest dpkg-query -W -f='${Version}' sysbox-ce 2>/dev/null || printf 'unknown')
created_at=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
if [ -f "$vm_state_out" ]; then
    existing_created=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("createdAt",""))' "$vm_state_out" 2>/dev/null || true)
    if [ -n "$existing_created" ]; then
        created_at=$existing_created
    fi
fi

python3 - "$vm_state_out" "$toolchain_fp" "$workspace_root" "$created_at" "$colima_ver" "$lima_ver" "$docker_ver" "$sysbox_ver" "$vm_cpus" "$vm_memory_gib" "$vm_disk_gib" <<'PY'
import json, sys
from pathlib import Path

out, fp, ws, created, colima_v, lima_v, docker_v, sysbox_v, cpus, mem_gib, disk_gib = sys.argv[1:]
payload = {
    "toolchainFingerprint": fp,
    "workspaceRoot": ws,
    "createdAt": created,
    "colimaVersion": colima_v,
    "limaVersion": lima_v,
    "dockerVersion": docker_v,
    "sysboxVersion": sysbox_v,
    "vmCpus": int(cpus),
    "vmMemoryGiB": int(mem_gib),
    "vmDiskGiB": int(disk_gib),
}
tmp = Path(out + ".new")
tmp.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
tmp.replace(out)
PY
