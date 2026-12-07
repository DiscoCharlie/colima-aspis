#!/bin/sh
# Jamf Pro activation script. Deploy the signed configuration profile, toolchain
# package, and service package before running this script.
# Optional Jamf script parameter $4: developer username (defaults to console user).
set -eu

fail() { printf 'Aspis: %s\n' "$*" >&2; exit 1; }
[ "$(/usr/bin/id -u)" = 0 ] || fail 'activation requires Jamf or a root administrator'

app='/Library/Application Support/Aspis'
label='org.example.colima.aspis'
blueprint="$app/service/$label.plist"
reader="$app/bin/aspis-policy-reader"
authz_bin="$app/bin/aspis-authz-linux-arm64"
newsyslog_src="$app/service/aspis-audit.newsyslog.conf"
target="/Library/LaunchDaemons/$label.plist"

for path in /Library '/Library/Application Support' "$app" "$app/service" "$app/bin" "$blueprint" "$reader" "$authz_bin"; do
    [ ! -L "$path" ] || fail "unexpected symlink $path"
    case "$(/usr/bin/stat -f '%u:%Lp' "$path" 2>/dev/null)" in
        0:644|0:755|0:750|0:700) ;;
        *) fail "untrusted package path $path" ;;
    esac
    listing=$(/bin/ls -lde "$path") || fail "cannot inspect $path"
    case "$listing" in
        *'
'*) fail "unexpected ACL on $path" ;;
    esac
done
[ -f "$blueprint" ] && [ -x "$reader" ] && [ -f "$authz_bin" ] || fail 'install the Aspis service package first'
/usr/bin/plutil -lint "$blueprint"
for executable in python3 colima limactl docker; do
    [ -x "$app/toolchain/bin/$executable" ] || fail "install the Aspis toolchain package first (missing $executable)"
done

uid=$(/usr/bin/id -u _aspis) || fail 'provision the dedicated _aspis account first'
primary_gid=$(/usr/bin/id -g _aspis)
[ "$uid" != 0 ] || fail 'the _aspis account must be unprivileged'
groups=$(/usr/bin/id -Gn _aspis | /usr/bin/tr ' ' '\n')
printf '%s\n' "$groups" | /usr/bin/grep -Fxq aspis-docker || fail 'add _aspis to the aspis-docker group'
if printf '%s\n' "$groups" | /usr/bin/grep -Fxq admin; then fail '_aspis must be a standard account'; fi
client_gid=$(/usr/bin/dscl . -read /Groups/aspis-docker PrimaryGroupID | /usr/bin/awk '$1 == "PrimaryGroupID:" {print $2}')
case "$client_gid" in ''|*[!0-9]*) fail 'create the local aspis-docker group first' ;; esac

if /bin/launchctl print "system/$label" > /dev/null 2>&1; then
    fail 'the service is already loaded; stop it explicitly before replacing it'
fi

create_private_directory() {
    directory=$1
    mode=$2
    gid=$3
    if [ ! -e "$directory" ] && [ ! -L "$directory" ]; then
        /usr/bin/install -d -m "$mode" -o "$uid" -g "$gid" "$directory"
    fi
    [ -d "$directory" ] && [ ! -L "$directory" ] || fail "unexpected state path $directory"
    [ "$(/usr/bin/stat -f '%u:%g:%Lp' "$directory")" = "$uid:$gid:$mode" ] \
        || fail "unexpected ownership or permissions on $directory"
}

create_private_directory /private/var/db/aspis 700 "$primary_gid"
create_private_directory /private/var/db/aspis/home 700 "$primary_gid"
create_private_directory /private/var/db/aspis-gateway 750 "$client_gid"
create_private_directory /private/var/db/aspis-status 755 0

# Verify forced policy is readable as _aspis and extract WorkspaceSubpath.
policy_json=$(/usr/bin/sudo -n -u _aspis /usr/bin/env -i HOME=/private/var/db/aspis/home PATH=/usr/bin:/bin \
    "$reader" --read) || fail 'the service account must receive a valid forced AspisPolicy'
workspace_subpath=$(printf '%s' "$policy_json" | "$app/toolchain/bin/python3" -I -c 'import json,sys; print(json.load(sys.stdin)["workspaceSubpath"])')

# Resolve target developer account for the scoped workspace mount (never $HOME).
dev_user=${4:-}
if [ -z "$dev_user" ]; then
    dev_user=$(/usr/bin/stat -f '%Su' /dev/console 2>/dev/null || true)
fi
case "$dev_user" in
    ''|root|_aspis|loginwindow) fail 'specify a valid developer username in Jamf parameter $4' ;;
esac
dev_home=$(/usr/bin/dscl . -read "/Users/$dev_user" NFSHomeDirectory 2>/dev/null | /usr/bin/awk '{print $2}')
[ -n "$dev_home" ] && [ -d "$dev_home" ] && [ ! -L "$dev_home" ] || fail "invalid home directory for $dev_user"
workspace_root="$dev_home/$workspace_subpath"

if [ ! -e "$workspace_root" ]; then
    /usr/bin/install -d -m 0770 -o "$dev_user" -g aspis-docker "$workspace_root"
fi
[ -d "$workspace_root" ] && [ ! -L "$workspace_root" ] || fail "workspace path must be a real directory: $workspace_root"
/usr/sbin/chown "$dev_user:aspis-docker" "$workspace_root"
/bin/chmod 0770 "$workspace_root"

# On CIS-hardened Macs where $HOME is 0700, grant traverse-only (search) permission
# to aspis-docker without granting read or list access to $HOME.
home_mode=$(/usr/bin/stat -f '%Lp' "$dev_home" 2>/dev/null || printf '755')
case "$home_mode" in
    *00|*0|*4)
        if ! /bin/ls -lde "$dev_home" 2>/dev/null | /usr/bin/grep -q 'group:aspis-docker allow search'; then
            /bin/chmod +a "group:aspis-docker allow search" "$dev_home" 2>/dev/null || true
        fi
        ;;
esac

# Apply inherited workspace ACL idempotently (avoid duplicating ACEs on re-run).
if ! /bin/ls -lde "$workspace_root" 2>/dev/null | /usr/bin/grep -q 'group:aspis-docker allow '; then
    /bin/chmod +a "group:aspis-docker allow list,add_file,search,add_subdirectory,delete_child,readattr,writeattr,readextattr,writeextattr,readsecurity,file_inherit,directory_inherit" "$workspace_root" 2>/dev/null || true
fi

printf '%s\n' "$workspace_root" > /private/var/db/aspis/workspace-root
/usr/sbin/chown _aspis:"$primary_gid" /private/var/db/aspis/workspace-root
/bin/chmod 0600 /private/var/db/aspis/workspace-root

# Pre-create audit log owned by _aspis and install newsyslog rotation.
for logfile in /private/var/log/aspis-audit.jsonl /private/var/log/aspis-service.log; do
    [ ! -L "$logfile" ] || fail "unexpected symlink $logfile"
    /usr/bin/touch "$logfile"
    /usr/sbin/chown _aspis:wheel "$logfile"
    /bin/chmod 0640 "$logfile"
done
if [ -f "$newsyslog_src" ] && [ ! -L "$newsyslog_src" ]; then
    /usr/bin/install -o root -g wheel -m 0644 "$newsyslog_src" /etc/newsyslog.d/org.example.colima.aspis.conf
fi

[ ! -L "$target" ] || fail 'unexpected LaunchDaemon symlink'
/usr/bin/install -o root -g wheel -m 0644 "$blueprint" "$target"
/bin/launchctl bootstrap system "$target"
