#!/bin/sh
# Jamf Pro computer Extension Attribute with a String data type.
install_root='/Library/Application Support/Aspis'
reader="$install_root/bin/aspis-managed-registry"

if [ ! -e "$reader" ] && [ ! -L "$reader" ]; then
    printf '%s\n' '<result>reader-missing</result>'
    exit 0
fi

# Jamf may run inventory as root. Only execute a reader from the expected
# root-owned package path with no writable or redirected components.
for item in /Library '/Library/Application Support' "$install_root" "$install_root/bin" "$reader"; do
    if [ -L "$item" ]; then
        printf '%s\n' '<result>reader-untrusted</result>'
        exit 0
    fi
    case "$(/usr/bin/stat -f '%u:%Lp' "$item" 2>/dev/null)" in
        0:755|0:750|0:700) ;;
        *) printf '%s\n' '<result>reader-untrusted</result>'; exit 0 ;;
    esac
    if ! details=$(/bin/ls -lde "$item" 2>/dev/null); then
        printf '%s\n' '<result>reader-untrusted</result>'
        exit 0
    fi
    case "$details" in
        *'
'*) printf '%s\n' '<result>reader-untrusted</result>'; exit 0 ;;
    esac
done

if [ -f "$reader" ] && [ -x "$reader" ] && "$reader" --read-service > /dev/null 2>&1; then
    printf '%s\n' '<result>forced-policy-valid</result>'
elif [ -f "$reader" ] && [ -x "$reader" ] && "$reader" > /dev/null 2>&1; then
    printf '%s\n' '<result>forced-registry-policy-only</result>'
else
    printf '%s\n' '<result>forced-policy-unavailable</result>'
fi
