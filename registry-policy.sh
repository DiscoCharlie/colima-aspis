#!/bin/sh
# Install inside the disposable Colima guest, as root.
set -eu

DEBIAN_FRONTEND=noninteractive apt-get -qy install squid nftables

# Squid sends DNS directly to the guest's IPv4 resolver. Ubuntu may expose
# only the local stub in /etc/resolv.conf.
resolver_file=/etc/resolv.conf
if [ -r /run/systemd/resolve/resolv.conf ]; then
    resolver_file=/run/systemd/resolve/resolv.conf
fi
resolver=$(awk '$1 == "nameserver" && $2 ~ /^[0-9.]+$/ && $2 !~ /^127\./ {print $2; exit}' "$resolver_file")
[ -n "$resolver" ]
cat > /etc/squid/squid.conf <<CONF
http_port 127.0.0.1:3128
dns_nameservers $resolver
shutdown_lifetime 1 seconds
acl registry_tls port 443
acl approved dstdomain -n "/etc/colima-registry-hosts"
http_access allow localhost CONNECT registry_tls approved
http_access deny all
cache deny all
CONF
squid -k parse
systemctl restart squid

mkdir -p /etc/systemd/system/docker.service.d
cat > /etc/systemd/system/docker.service.d/registry-proxy.conf <<'CONF'
[Unit]
Requires=colima-registry-egress.service squid.service
After=colima-registry-egress.service squid.service

[Service]
Environment="HTTP_PROXY=http://127.0.0.1:3128"
Environment="HTTPS_PROXY=http://127.0.0.1:3128"
Environment="NO_PROXY="
CONF

# Preserve management replies and the configured DNS path. Colima's local
# dnsmasq forwards DNS to the Lima gateway. Only the proxy may open HTTPS.
proxy_uid=$(id -u proxy)
resolver_uid=$(id -u dnsmasq 2>/dev/null || printf '%s\n' "$proxy_uid")
host_gateway=$(ip -4 route show default | awk '$2 == "via" {print $3; exit}')
[ -n "$host_gateway" ]
cat > /etc/colima-registry-egress.nft <<RULES
table inet colima_registry_lab {
    chain output {
        type filter hook output priority filter; policy drop;
        oifname "lo" accept
        ct state established,related ct direction reply accept
        meta skuid $resolver_uid meta l4proto { udp, tcp } ct original proto-dst 53 accept
        meta l4proto { udp, tcp } ct original ip daddr $resolver ct original proto-dst 53 accept
        ip daddr $host_gateway counter reject
        meta skuid $proxy_uid tcp dport 443 accept
        limit rate 4/second log prefix "colima-registry deny "
        counter reject
    }
    chain forward {
        type filter hook forward priority filter; policy drop;
        counter reject
    }
}
RULES

cat > /etc/systemd/system/colima-registry-egress.service <<'CONF'
[Unit]
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f /etc/colima-registry-egress.nft
CONF

systemctl daemon-reload
systemctl restart docker
