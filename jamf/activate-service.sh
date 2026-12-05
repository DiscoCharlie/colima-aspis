#!/bin/sh
# Jamf policy script. Install and scope the service package and profile first.
set -eu

fail() { printf 'Aspis: %s\n' "$*" >&2; exit 1; }
[ "$(/usr/bin/id -u)" = 0 ] || fail 'activation requires Jamf or a root administrator'

app='/Library/Application Support/Aspis'
label='org.example.colima.aspis'
blueprint="$app/service/$label.plist"
reader="$app/bin/aspis-managed-registry"
target="/Library/LaunchDaemons/$label.plist"

for path in /Library '/Library/Application Support' "$app" "$app/service" "$app/bin" "$blueprint" "$reader"; do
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
[ -f "$blueprint" ] && [ -x "$reader" ] || fail 'install the Aspis service package first'
/usr/bin/plutil -lint "$blueprint"
[ -f "$app/service/approved-image" ] || fail 'install the administrator-approved image reference'
for executable in python3 colima limactl docker; do
    [ -x "$app/toolchain/bin/$executable" ] || fail 'install the Aspis toolchain package first'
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
    listing=$(/bin/ls -lde "$directory") || fail "cannot inspect $directory"
    case "$listing" in
        *'
'*) fail "unexpected ACL on $directory" ;;
    esac
}

create_private_directory /private/var/db/aspis 700 "$primary_gid"
create_private_directory /private/var/db/aspis/home 700 "$primary_gid"
create_private_directory /private/var/db/aspis-gateway 750 "$client_gid"
/usr/bin/sudo -n -u _aspis /usr/bin/env -i HOME=/private/var/db/aspis/home PATH=/usr/bin:/bin \
    "$reader" > /dev/null || fail 'the service account must receive a valid forced registry policy'

[ ! -L "$target" ] || fail 'unexpected LaunchDaemon symlink'
/usr/bin/install -o root -g wheel -m 644 "$blueprint" "$target"
/bin/launchctl bootstrap system "$target"
