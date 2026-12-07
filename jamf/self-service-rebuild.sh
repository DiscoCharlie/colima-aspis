#!/bin/sh
# Jamf Pro Self Service policy script: "Rebuild & Update Aspis VM".
# Triggers a clean VM delete, Lima base-image cache purge, and fresh rebuild while
# preserving the developer's host ~/workspace directory.
set -eu

[ "$(/usr/bin/id -u)" = 0 ] || { printf '%s\n' 'Aspis: must run as root via Jamf Self Service' >&2; exit 1; }

app='/Library/Application Support/Aspis'
py="$app/toolchain/bin/python3"
state_dir='/private/var/db/aspis'
status_json='/private/var/db/aspis-status/status.json'
marker="$state_dir/force-recreate"

[ -x "$py" ] || { printf '%s\n' 'Aspis: toolchain is not installed' >&2; exit 1; }
[ -d "$state_dir" ] && [ ! -L "$state_dir" ] || { printf '%s\n' 'Aspis: service state directory missing' >&2; exit 1; }

old_created=''
if [ -f "$status_json" ]; then
    old_created=$("$py" -I -c 'import json,sys; print(json.load(open(sys.argv[1])).get("vmCreatedAt",""))' "$status_json" 2>/dev/null || true)
fi

# Signal the _aspis LaunchDaemon supervisor to delete the VM, purge Lima's base-image cache, and rebuild.
/usr/bin/touch "$marker"
/usr/sbin/chown _aspis "$marker"
/bin/chmod 0600 "$marker"
printf '%s\n' 'Aspis: VM rebuild requested; waiting for fresh VM to become healthy...'

# Wait up to 10 minutes for the supervisor to complete the rebuild.
elapsed=0
timeout=600
while [ "$elapsed" -lt "$timeout" ]; do
    if [ -f "$status_json" ]; then
        ready=$("$py" -I - "$status_json" "$old_created" <<'PY' 2>/dev/null || printf 'waiting'
import json, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
old_created = sys.argv[2]
new_created = data.get("vmCreatedAt", "")
if (
    data.get("status") == "healthy"
    and not data.get("vmStale")
    and new_created
    and new_created != old_created
):
    print("ready")
else:
    print("waiting")
PY
)
        if [ "$ready" = 'ready' ]; then
            printf '%s\n' 'Aspis: VM rebuild complete and healthy.'
            exit 0
        fi
    fi
    sleep 5
    elapsed=$((elapsed + 5))
done

printf '%s\n' 'Aspis: VM rebuild is still in progress; check /private/var/db/aspis-status/status.json.' >&2
exit 1
