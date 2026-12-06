#!/usr/bin/env python3
"""Permit the private Lima network to open TLS tunnels to managed public hosts."""

import http.server
import ipaddress
import os
import re
import select
import socket
import socketserver
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path


AUTHORITY = re.compile(r"([a-z0-9][a-z0-9.-]{0,251}[a-z0-9]):443", re.ASCII | re.IGNORECASE)


def route_for(address):
    result = subprocess.run(["/sbin/route", "-n", "get", "-inet", str(address)],
                            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=2)
    return {} if result.returncode else dict(
        (key.strip(), value.strip()) for key, value in
        (line.split(":", 1) for line in result.stdout.splitlines() if ":" in line))


def via_default_route(address):
    route = route_for(address)
    flags = set(route.get("flags", "").strip("<>").split(","))
    if "GATEWAY" not in flags or {"LOCAL", "LLINFO", "REJECT", "BLACKHOLE"} & flags:
        return False
    if route.get("destination") == "default":
        return True
    # macOS may cache a connected destination as a host route cloned from the default route.
    if not {"HOST", "WASCLONED"} <= flags:
        return False
    default = route_for("default")
    return all(route.get(field) and route[field] == default.get(field) for field in ("gateway", "interface"))


def dial_public(host):
    endpoints = socket.getaddrinfo(host + ".", 443, socket.AF_INET, socket.SOCK_STREAM)
    for _, _, _, _, endpoint in endpoints:
        address = ipaddress.IPv4Address(endpoint[0])
        if not address.is_global or address.is_multicast or not via_default_route(address):
            continue
        conn = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            conn.settimeout(8)
            conn.connect(endpoint)
            return conn
        except OSError:
            conn.close()
    raise OSError("no approved public route")


class Proxy(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    request_queue_size = 32

    def __init__(self, path, hosts):
        self.hosts = hosts
        self.slots = threading.BoundedSemaphore(self.request_queue_size)
        super().__init__(path, Tunnel)

    def permits(self, host):
        try:
            return host in self.hosts.read_text().splitlines()
        except OSError:
            return False

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()


class Tunnel(http.server.BaseHTTPRequestHandler):
    timeout = 8
    rbufsize = 0

    def log_message(self, *_):
        pass

    def do_CONNECT(self):
        target = AUTHORITY.fullmatch(self.path)
        host = target[1].lower() if target else ""
        if not target or not self.server.permits(host):
            self.send_error(403, "Host outside Aspis policy")
            return
        try:
            upstream = dial_public(host)
        except (OSError, subprocess.SubprocessError):
            self.send_error(502, "No approved public route")
            return
        try:
            with upstream:
                self.send_response_only(200, "Connection established")
                self.end_headers()
                peers = {self.connection: upstream, upstream: self.connection}
                idle_until = time.monotonic() + 60
                while peers and time.monotonic() < idle_until and self.server.permits(host):
                    ready, _, _ = select.select(list(peers), [], [], 1)
                    if ready:
                        idle_until = time.monotonic() + 60
                    for peer in ready:
                        data = peer.recv(65536)
                        if data:
                            peers[peer].sendall(data)
                        else:
                            peers.pop(peer).shutdown(socket.SHUT_WR)
        except OSError:
            pass


if __name__ == "__main__":
    socket_path, hosts_path = map(Path, sys.argv[1:])
    os.umask(0o077)
    try:
        existing = socket_path.lstat()
    except FileNotFoundError:
        pass
    else:
        if existing.st_uid != os.getuid() or not stat.S_ISSOCK(existing.st_mode):
            sys.exit("Aspis proxy path is occupied")
        socket_path.unlink()
    with Proxy(str(socket_path), hosts_path) as server:
        server.serve_forever()
