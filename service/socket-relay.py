#!/usr/bin/env python3
"""Transparent peer-authenticated Unix socket relay for Aspis.

Exposes the managed VM's Docker socket to members of the authorized macOS group
while keeping Colima's state directory (SSH keys, Lima config, VM disk) private
to the _aspis service account. Policy enforcement happens inside the VM via the
Docker Engine AuthZ plugin, preserving full Docker CLI, BuildKit, Compose, and
exec compatibility.
"""

import argparse
import ctypes
import json
import os
import select
import signal
import socket
import stat
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path


def emit_audit(event, decision, reason="", peer_uid=None):
    payload = {
        "ts": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "component": "socket-relay",
        "event": event,
        "decision": decision,
    }
    if reason:
        payload["reason"] = reason
    if peer_uid is not None:
        payload["peer_uid"] = peer_uid
    sys.stdout.write(json.dumps(payload, separators=(",", ":")) + "\n")
    sys.stdout.flush()


class DarwinPeerAuthorizer:
    """Verify connecting Unix socket peers via kernel credentials and macOS group membership."""

    uuid_t = ctypes.c_ubyte * 16

    def __init__(self, allowed_gid):
        libc = ctypes.CDLL(None, use_errno=True)
        u32_ptr = ctypes.POINTER(ctypes.c_uint32)
        self._getpeereid = libc.getpeereid
        self._getpeereid.argtypes = [ctypes.c_int, u32_ptr, u32_ptr]
        self._getpeereid.restype = ctypes.c_int

        self._uid_to_uuid = libc.mbr_uid_to_uuid
        self._uid_to_uuid.argtypes = [ctypes.c_uint32, self.uuid_t]
        self._uid_to_uuid.restype = ctypes.c_int

        self._check_membership = libc.mbr_check_membership
        self._check_membership.argtypes = [self.uuid_t, self.uuid_t, ctypes.POINTER(ctypes.c_int)]
        self._check_membership.restype = ctypes.c_int

        gid_to_uuid = libc.mbr_gid_to_uuid
        gid_to_uuid.argtypes = [ctypes.c_uint32, self.uuid_t]
        gid_to_uuid.restype = ctypes.c_int

        self._group_uuid = self.uuid_t()
        if gid_to_uuid(allowed_gid, self._group_uuid) != 0:
            raise ValueError(f"could not resolve group UUID for gid {allowed_gid}")

    def authorize(self, conn):
        uid = ctypes.c_uint32()
        gid = ctypes.c_uint32()
        if self._getpeereid(conn.fileno(), ctypes.byref(uid), ctypes.byref(gid)) != 0:
            return False, None
        user_uuid = self.uuid_t()
        is_member = ctypes.c_int(0)
        if (
            self._uid_to_uuid(uid.value, user_uuid) != 0
            or self._check_membership(user_uuid, self._group_uuid, ctypes.byref(is_member)) != 0
        ):
            return False, uid.value
        return bool(is_member.value), uid.value


def pump_bidirectional(client_sock, upstream_sock, stop_event):
    """Relay raw bytes between client and upstream until both directions close."""
    socks = [client_sock, upstream_sock]
    client_open = True
    upstream_open = True
    try:
        while not stop_event.is_set() and (client_open or upstream_open):
            read_list = []
            if client_open:
                read_list.append(client_sock)
            if upstream_open:
                read_list.append(upstream_sock)
            if not read_list:
                break
            readable, _, _ = select.select(read_list, [], [], 1.0)
            for sock in readable:
                other = upstream_sock if sock is client_sock else client_sock
                try:
                    chunk = sock.recv(65536)
                except OSError:
                    chunk = b""
                if not chunk:
                    if sock is client_sock:
                        client_open = False
                    else:
                        upstream_open = False
                    try:
                        other.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass
                    continue
                try:
                    other.sendall(chunk)
                except OSError:
                    return
    finally:
        for sock in socks:
            try:
                sock.close()
            except OSError:
                pass


def handle_client(client_sock, upstream_path, authorizer, stop_event, conn_sem=None):
    try:
        if authorizer is not None:
            allowed, peer_uid = authorizer.authorize(client_sock)
            if not allowed:
                emit_audit("socket_connect", "deny", reason="unauthorized_peer", peer_uid=peer_uid)
                try:
                    client_sock.close()
                except OSError:
                    pass
                return

        upstream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            upstream.settimeout(10.0)
            upstream.connect(str(upstream_path))
            upstream.settimeout(None)
        except OSError:
            emit_audit("socket_connect", "error", reason="upstream_unavailable")
            try:
                client_sock.close()
            except OSError:
                pass
            try:
                upstream.close()
            except OSError:
                pass
            return

        pump_bidirectional(client_sock, upstream, stop_event)
    finally:
        if conn_sem is not None:
            conn_sem.release()


def serve(listen_path, upstream_path, socket_gid=None, stop_event=None, max_connections=128, ready_event=None):
    listen = Path(listen_path)
    upstream = Path(upstream_path)
    if stop_event is None:
        stop_event = threading.Event()
    if max_connections < 1:
        raise ValueError("max_connections must be >= 1")

    authorizer = DarwinPeerAuthorizer(socket_gid) if socket_gid is not None else None
    conn_sem = threading.BoundedSemaphore(max_connections)

    if listen.exists() or listen.is_symlink():
        info = listen.lstat()
        if not stat.S_ISSOCK(info.st_mode):
            raise ValueError(f"refusing to unlink non-socket path: {listen}")
        listen.unlink()

    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    old_umask = os.umask(0o177)
    try:
        server.bind(str(listen))
    finally:
        os.umask(old_umask)

    if socket_gid is not None:
        os.chown(listen, -1, socket_gid)
        os.chmod(listen, 0o660)
    else:
        os.chmod(listen, 0o600)

    server.listen(128)
    server.settimeout(0.5)
    if ready_event is not None:
        ready_event.set()
    emit_audit("startup", "info", reason="listening")

    workers = []
    try:
        while not stop_event.is_set():
            try:
                client_sock, _ = server.accept()
            except socket.timeout:
                workers = [t for t in workers if t.is_alive()]
                continue
            except OSError:
                break
            if not conn_sem.acquire(blocking=False):
                emit_audit("socket_connect", "deny", reason="connection_limit_reached")
                try:
                    client_sock.close()
                except OSError:
                    pass
                workers = [t for t in workers if t.is_alive()]
                continue
            worker = threading.Thread(
                target=handle_client,
                args=(client_sock, upstream, authorizer, stop_event, conn_sem),
                daemon=True,
            )
            worker.start()
            workers.append(worker)
    finally:
        server.close()
        try:
            if listen.exists() and stat.S_ISSOCK(listen.lstat().st_mode):
                listen.unlink()
        except OSError:
            pass
        deadline = time.monotonic() + 3.0
        for worker in workers:
            remaining = max(0.0, deadline - time.monotonic())
            worker.join(timeout=remaining)


def main():
    parser = argparse.ArgumentParser(description="Peer-authenticated Unix socket relay for Aspis.")
    parser.add_argument("listen_socket", help="Frontend Unix socket path exposed to developers")
    parser.add_argument("upstream_socket", help="Private Colima Docker Unix socket path")
    parser.add_argument("--socket-gid", type=int, default=None, help="Authorized macOS group GID")
    parser.add_argument("--max-connections", type=int, default=128, help="Maximum concurrent client connections")
    args = parser.parse_args()

    stop_event = threading.Event()

    def on_signal(signum, _frame):
        stop_event.set()

    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGINT, on_signal)
    serve(
        args.listen_socket,
        args.upstream_socket,
        socket_gid=args.socket_gid,
        stop_event=stop_event,
        max_connections=args.max_connections,
    )


if __name__ == "__main__":
    main()
