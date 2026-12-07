#!/bin/sh
# Jamf Pro Computer Extension Attribute (String).
# Reports forced policy validity, LaunchDaemon health, and VM generation/age compliance.
set -eu

install_root='/Library/Application Support/Aspis'
reader="$install_root/bin/aspis-policy-reader"
py="$install_root/toolchain/bin/python3"
label='org.example.colima.aspis'
vm_state='/private/var/db/aspis/vm-state.json'

emit() { printf '<result>%s</result>\n' "$1"; exit 0; }

if [ ! -e "$reader" ] && [ ! -L "$reader" ]; then
    emit 'reader-missing'
fi

# Verify root-owned, non-symlink, no-ACL installation path before executing reader.
for item in /Library '/Library/Application Support' "$install_root" "$install_root/bin" "$reader"; do
    if [ -L "$item" ]; then
        emit 'reader-untrusted'
    fi
    case "$(/usr/bin/stat -f '%u:%Lp' "$item" 2>/dev/null)" in
        0:755|0:750|0:700) ;;
        *) emit 'reader-untrusted' ;;
    esac
    details=$(/bin/ls -lde "$item" 2>/dev/null) || emit 'reader-untrusted'
    case "$details" in
        *'
'*) emit 'reader-untrusted' ;;
    esac
done

policy_json=$("$reader" --read 2>/dev/null) || emit 'policy-unavailable'

if ! /bin/launchctl print "system/$label" > /dev/null 2>&1; then
    emit 'daemon-stopped'
fi

if [ ! -f "$vm_state" ] || [ ! -x "$py" ]; then
    emit 'vm-provisioning'
fi

result=$(printf '%s' "$policy_json" | "$py" -I - "$vm_state" 2>/dev/null <<'PY'
import json, sys
from datetime import datetime, timezone

policy = json.load(sys.stdin)
state = json.load(open(sys.argv[1], encoding="utf-8"))
gen = int(state.get("vmGeneration", 0))
min_gen = int(policy.get("minVMGeneration", 1))
max_age = int(policy.get("maxVMAgeDays", 30))
created = datetime.fromisoformat(state["createdAt"].replace("Z", "+00:00"))
age_days = int((datetime.now(timezone.utc) - created).total_seconds() // 86400)

if gen < min_gen:
    print(f"vm-stale-generation:gen={gen}<{min_gen}")
elif age_days >= max_age:
    print(f"vm-expired:age={age_days}d>={max_age}d")
else:
    print(f"healthy:gen={gen}:age={age_days}d")
PY
) || emit 'vm-state-invalid'

emit "$result"
