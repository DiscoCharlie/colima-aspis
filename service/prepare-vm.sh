#!/bin/sh
# Run only through the service supervisor with its private Colima environment.
set -eu

[ "$#" -ge 1 ]
policy=$1
shift
source_dir=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
profile_dir="$COLIMA_HOME/aspis"
profile_config="$profile_dir/colima.yaml"
guest() { colima ssh --profile aspis -- "$@"; }

mkdir -p "$profile_dir"
if [ ! -f "$profile_config" ]; then
    cp "$source_dir/colima.yaml" "$profile_config"
fi
colima start aspis --template=false --activate=false --ssh-config=false \
    --ssh-agent=false --mount=none --port-forwarder=none --network-address=false

if [ ! -f "$profile_dir/aspis-runtime-ready" ]; then
    package=sysbox-ce_0.7.2.linux_arm64.deb
    download=$(mktemp "$TMPDIR/sysbox.XXXXXX")
    trap 'rm -f "$download"' EXIT
    /usr/bin/curl -fsSL --retry 2 --max-time 120 -o "$download" \
        "https://github.com/nestybox/sysbox/releases/download/v0.7.2/$package"
    printf '%s  %s\n' b565c1ae4fbd4df4892e771edf121e4308db5b4699402b45768d00cda52ea2e9 "$download" \
        | /usr/bin/shasum -a 256 -c
    guest sh -c 'cat > "/tmp/$1"' sh "$package" < "$download"
    guest sudo env DEBIAN_FRONTEND=noninteractive apt-get -q update
    guest sudo env DEBIAN_FRONTEND=noninteractive apt-get -qy install "/tmp/$package"

    cp "$source_dir/colima.yaml" "$profile_config.new"
    cat >> "$profile_config.new" <<'YAML'

docker:
  default-runtime: sysbox-runc
  runtimes:
    sysbox-runc:
      path: /usr/bin/sysbox-runc
YAML
    mv "$profile_config.new" "$profile_config"
    colima restart aspis
    : > "$profile_dir/aspis-runtime-ready"
fi

[ "$(guest dpkg-query -W -f='${Version}' sysbox-ce)" = '0.7.2.linux' ]
guest systemctl is-active --quiet sysbox
[ "$(guest docker info --format '{{.DefaultRuntime}}')" = sysbox-runc ]
if [ "$(guest docker info --format '{{.MemoryLimit}} {{.SwapLimit}} {{.CPUCfsQuota}} {{.PidsLimit}}')" != 'true true true true' ]; then
    printf '%s\n' 'Docker must support CPU, memory, swap and process limits.' >&2
    exit 1
fi
guest sh -ec 'mounts=$(findmnt -rn -o FSTYPE); ! printf "%s\n" "$mounts" | grep -Ex "virtiofs|9p|fuse.sshfs"'
guest sudo tee /etc/colima-registry-hosts < "$policy" > /dev/null
guest sudo sh -s < "$source_dir/registry-policy.sh"
for service in colima-registry-egress squid docker; do
    guest systemctl is-active --quiet "$service"
done
for image; do
    guest docker pull --quiet "$image"
done
