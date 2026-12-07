#!/bin/sh
# Jamf Pro scheduled maintenance script for VM patching and age-based rotation.
# Schedule monthly (or run immediately on CVE advisory with Jamf parameter $4=--force).
set -eu

[ "$(/usr/bin/id -u)" = 0 ] || { printf '%s\n' 'Aspis: must run as root' >&2; exit 1; }

app='/Library/Application Support/Aspis'
reader="$app/bin/aspis-policy-reader"
py="$app/toolchain/bin/python3"
state_dir='/private/var/db/aspis'
vm_state="$state_dir/vm-state.json"
marker="$state_dir/force-recreate"

if [ ! -x "$reader" ] || [ ! -x "$py" ]; then
    printf '%s\n' 'Aspis: service or toolchain is not installed' >&2
    exit 1
fi

force_flag=${4:-}
if [ "$force_flag" = '--force' ]; then
    /usr/bin/touch "$marker"
    /usr/sbin/chown _aspis "$marker"
    /bin/chmod 0600 "$marker"
    printf '%s\n' 'Aspis: forced VM recreate scheduled'
    exit 0
fi

policy_json=$("$reader" --read) || { printf '%s\n' 'Aspis: forced policy unavailable' >&2; exit 1; }

if [ ! -f "$vm_state" ]; then
    printf '%s\n' 'Aspis: no vm-state.json present yet'
    exit 0
fi

status=$(printf '%s' "$policy_json" | "$py" -I - "$vm_state" <<'PY'
import json, sys
from datetime import datetime, timezone

policy = json.load(sys.stdin)
state = json.load(open(sys.argv[1], encoding="utf-8"))
gen = state.get("vmGeneration", 0)
min_gen = policy.get("minVMGeneration", 1)
max_age = policy.get("maxVMAgeDays", 30)
created = datetime.fromisoformat(state["createdAt"].replace("Z", "+00:00"))
age_days = (datetime.now(timezone.utc) - created).total_seconds() / 86400.0

if gen < min_gen:
    print(f"recreate:generation:{gen}<{min_gen}")
elif age_days >= max_age:
    print(f"recreate:age:{int(age_days)}d>={max_age}d")
else:
    print(f"fresh:gen={gen}:age={int(age_days)}d")
PY
)

case "$status" in
    recreate:*)
        /usr/bin/touch "$marker"
        /usr/sbin/chown _aspis "$marker"
        /bin/chmod 0600 "$marker"
        printf 'Aspis: scheduled VM recreate (%s)\n' "$status"
        ;;
    *)
        printf 'Aspis: VM is up to date (%s)\n' "$status"
        ;;
esac
