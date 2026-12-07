#!/bin/sh
# Provision and harden the stock Colima VM for Aspis.
# Invoked only by the _aspis LaunchDaemon supervisor with private Colima state.
set -eu

[ "$#" -eq 5 ] || {
    printf '%s\n' 'Usage: prepare-vm.sh POLICY_JSON WORKSPACE_ROOT VM_GENERATION TOOLCHAIN_FP VM_STATE_OUT' >&2
    exit 2
}

policy_json=$1
workspace_root=$2
vm_generation=$3
toolchain_fp=$4
vm_state_out=$5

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
sysbox_version='0.7.2'
sysbox_deb="sysbox-ce_${sysbox_version}.linux_arm64.deb"
sysbox_sha256='b565c1ae4fbd4df4892e771edf121e4308db5b4699402b45768d00cda52ea2e9'
prestaged_sysbox="$source_dir/toolchain/share/sysbox/$sysbox_deb"

guest() { colima ssh --profile aspis -- "$@"; }

write_colima_config() {
    include_docker_hardening=$1
    mkdir -p "$profile_dir"
    cat > "$profile_config.new" <<YAML
arch: aarch64
vmType: vz
mountType: virtiofs
cpu: 4
memory: 8
disk: 60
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

# Install checksum-pinned Sysbox CE on first VM boot (prefer pre-staged local .deb).
if [ ! -f "$profile_dir/aspis-runtime-ready" ]; then
    if [ -f "$prestaged_sysbox" ] && [ ! -L "$prestaged_sysbox" ]; then
        deb_source=$prestaged_sysbox
    else
        deb_source=$(mktemp "$TMPDIR/sysbox.XXXXXX")
        trap 'rm -f "$deb_source"' EXIT
        /usr/bin/curl -fsSL --proto '=https' --proto-redir '=https' --retry 2 --max-time 120 -o "$deb_source" \
            "https://github.com/nestybox/sysbox/releases/download/v${sysbox_version}/${sysbox_deb}"
    fi
    printf '%s  %s\n' "$sysbox_sha256" "$deb_source" | /usr/bin/shasum -a 256 -c -
    guest sh -c 'cat > "/tmp/$1"' sh "$sysbox_deb" < "$deb_source"
    guest sudo env DEBIAN_FRONTEND=noninteractive apt-get -q update
    guest sudo env DEBIAN_FRONTEND=noninteractive apt-get -qy install "/tmp/$sysbox_deb"
    guest rm -f "/tmp/$sysbox_deb"

    write_colima_config true
    : > "$profile_dir/aspis-runtime-ready"
fi

# Install or update the static Go aspis-authz plugin binary and forced policy inside the VM.
guest sudo install -d -m 0700 -o root -g root /etc/aspis /run/docker/plugins
guest sudo sh -c 'cat > /usr/local/bin/aspis-authz.new && chmod 0755 /usr/local/bin/aspis-authz.new && mv /usr/local/bin/aspis-authz.new /usr/local/bin/aspis-authz' < "$authz_bin"
guest sudo sh -c 'cat > /etc/aspis/policy.json.new && chmod 0600 /etc/aspis/policy.json.new && mv /etc/aspis/policy.json.new /etc/aspis/policy.json' < "$policy_json"

# Install systemd unit for aspis-authz (starts before docker.service).
guest sudo tee /etc/systemd/system/aspis-authz.service > /dev/null <<'UNIT'
[Unit]
Description=Aspis Docker Engine Authorization Plugin
Before=docker.service
After=local-fs.target network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/aspis-authz -policy /etc/aspis/policy.json -socket /run/docker/plugins/aspis-authz.sock -proxy-addr 127.0.0.1:3128
Restart=always
RestartSec=2
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
UNIT

# Wire docker.service to aspis-authz's loopback HTTPS CONNECT proxy so BuildKit FROM pulls
# obey DaemonProxyHosts without affecting container networking.
guest sudo mkdir -p /etc/systemd/system/docker.service.d
guest sudo tee /etc/systemd/system/docker.service.d/aspis-authz.conf > /dev/null <<'DROPIN'
[Unit]
Requires=aspis-authz.service
After=aspis-authz.service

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
systemctl enable --now aspis-authz.service
systemctl restart aspis-authz.service
systemctl restart docker.service
'

# Verify guest runtime, AuthZ, BuildKit proxy, and workspace isolation invariants.
guest systemctl is-active --quiet sysbox
guest systemctl is-active --quiet aspis-authz
guest systemctl is-active --quiet docker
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

python3 - "$vm_state_out" "$vm_generation" "$toolchain_fp" "$workspace_root" "$created_at" "$colima_ver" "$lima_ver" "$docker_ver" "$sysbox_ver" <<'PY'
import json, sys
from pathlib import Path

out, gen, fp, ws, created, colima_v, lima_v, docker_v, sysbox_v = sys.argv[1:]
payload = {
    "vmGeneration": int(gen),
    "toolchainFingerprint": fp,
    "workspaceRoot": ws,
    "createdAt": created,
    "colimaVersion": colima_v,
    "limaVersion": lima_v,
    "dockerVersion": docker_v,
    "sysboxVersion": sysbox_v,
}
tmp = Path(out + ".new")
tmp.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
tmp.replace(out)
PY
