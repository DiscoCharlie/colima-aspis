#!/usr/bin/env python3
"""Restricted Docker endpoint for one disposable Colima VM."""

import argparse
import ctypes
import hashlib
import http.client
import json
import os
import re
import select
import socket
import sqlite3
import ssl
import stat
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from socketserver import ThreadingMixIn, UnixStreamServer
from urllib.parse import parse_qsl, quote, urlencode, urlsplit


IMAGE_ID = r"sha256:[a-f0-9]{64}"
REPOSITORY = re.compile(
    r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?"
    r"/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)*"
)
GITHUB_CONTENTS_URL = re.compile(
    r"https://api\.github\.com/repos/[A-Za-z0-9-]+/[A-Za-z0-9._-]+/contents/"
    r"[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*(?:\?ref=[A-Za-z0-9._/-]+)?"
)
CONTAINER_ID = r"[a-f0-9]{64}"
TARGET = re.compile(r"(/v1\.[0-9]{1,3})?(/[a-zA-Z0-9/_.-]+)")
CONTAINER = re.compile(rf"/containers/({CONTAINER_ID})(?:/(json|logs|start|wait|stop))?")
RESPONSE_HEADERS = {"api-version", "content-type", "docker-experimental", "ostype"}
API_AREAS = {"build", "containers", "exec", "images", "networks", "plugins", "swarm", "volumes"}
RESOURCE_LIMITS = {"NanoCpus": 1_000_000_000, "Memory": 1 << 30, "MemorySwap": 1 << 30, "PidsLimit": 256}
HOST_DEFAULTS = {
    "ConsoleSize": [0, 0],
    "LogConfig": {"Type": "", "Config": {}},
    "MemorySwappiness": -1,
    "RestartPolicy": {"Name": "no", "MaximumRetryCount": 0},
}
HOST_DENIALS = {
    "Binds": "mount", "Mounts": "mount", "VolumesFrom": "mount",
    "Devices": "device", "DeviceRequests": "device", "DeviceCgroupRules": "device",
    "PidMode": "namespace", "IpcMode": "namespace", "UTSMode": "namespace", "UsernsMode": "namespace",
    "Privileged": "privileged", "CapAdd": "capability", "SecurityOpt": "security_option",
    "PortBindings": "publish_port", "PublishAllPorts": "publish_port",
}


class Denied(ValueError):
    def __init__(self, message, reason="request_options"):
        super().__init__(message)
        self.reason = reason


class MissingImage(ValueError):
    pass


class DarwinPeers:
    """Identify the connecting account and its current group membership."""

    uuid = ctypes.c_ubyte * 16

    def __init__(self, gid):
        libc = ctypes.CDLL(None, use_errno=True)
        uint_pointer = ctypes.POINTER(ctypes.c_uint32)
        self.getpeereid = libc.getpeereid
        self.getpeereid.argtypes = [ctypes.c_int, uint_pointer, uint_pointer]
        self.getpeereid.restype = ctypes.c_int
        self.user_uuid = libc.mbr_uid_to_uuid
        self.user_uuid.argtypes = [ctypes.c_uint32, self.uuid]
        self.user_uuid.restype = ctypes.c_int
        self.is_member = libc.mbr_check_membership
        self.is_member.argtypes = [self.uuid, self.uuid, ctypes.POINTER(ctypes.c_int)]
        self.is_member.restype = ctypes.c_int
        group_uuid = libc.mbr_gid_to_uuid
        group_uuid.argtypes = [ctypes.c_uint32, self.uuid]
        group_uuid.restype = ctypes.c_int
        self.group = self.uuid()
        if group_uuid(gid, self.group) != 0:
            raise ValueError("could not resolve the socket group")

    def uid(self, conn):
        uid, gid = ctypes.c_uint32(), ctypes.c_uint32()
        if self.getpeereid(conn.fileno(), ctypes.byref(uid), ctypes.byref(gid)) != 0:
            raise OSError("could not identify the socket peer")
        return uid.value

    def owner(self, uid):
        user, member = self.uuid(), ctypes.c_int()
        if self.user_uuid(uid, user) or self.is_member(user, self.group, ctypes.byref(member)) or not member.value:
            return None
        return bytes(user).hex()


class ConnectionLimits:
    def __init__(self, connections=32, per_user=8, waits=8, waits_per_user=4):
        self.lock = threading.Lock()
        self.connections = (connections, per_user, {})
        self.waits = (waits, waits_per_user, {})

    def acquire(self, uid, *, wait=False):
        limit, per_user, counts = self.waits if wait else self.connections
        with self.lock:
            if sum(counts.values()) >= limit or counts.get(uid, 0) >= per_user:
                return False
            counts[uid] = counts.get(uid, 0) + 1
            return True

    def release(self, uid, *, wait=False):
        counts = (self.waits if wait else self.connections)[2]
        with self.lock:
            counts[uid] -= 1
            if counts[uid] == 0:
                del counts[uid]


class AuditLog:
    def __init__(self):
        self.lock = threading.Lock()
        self.window = 0
        self.count = 0
        self.suppressed = 0

    @staticmethod
    def write(data):
        try:
            print(json.dumps({"time": int(time.time()), **data}), file=sys.stderr, flush=True)
        except OSError:
            pass

    def event(self, uid, status, reason):
        window = int(time.monotonic()) // 10
        with self.lock:
            if window != self.window:
                if self.suppressed:
                    self.write({"event": "endpoint_audit_suppressed", "count": self.suppressed})
                self.window, self.count, self.suppressed = window, 0, 0
            if self.count >= 100:
                self.suppressed += 1
                return
            self.count += 1
            self.write({"event": "endpoint", "uid": uid, "status": status, "reason": reason})


class ManagedPolicy:
    def __init__(self, reader, snapshot, reader_args=()):
        self.command = [reader, *reader_args]
        self.applied = snapshot.read_bytes()

    def matches(self):
        if not self.applied:
            return False
        try:
            result = subprocess.run(self.command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=5)
        except (OSError, subprocess.TimeoutExpired):
            return False
        return result.returncode == 0 and result.stdout == self.applied


class ManagedContainers:
    def __init__(self, path):
        self.lock = threading.Lock()
        self.db = sqlite3.connect(str(path) if path else ":memory:", check_same_thread=False)
        self.db.execute("CREATE TABLE IF NOT EXISTS containers (id TEXT NOT NULL PRIMARY KEY)")
        self.db.execute("CREATE TABLE IF NOT EXISTS scoped_containers (id TEXT NOT NULL PRIMARY KEY, owner TEXT NOT NULL)")

    def contains(self, container_id, owner):
        with self.lock:
            if owner is None:
                return self.db.execute("SELECT 1 FROM containers WHERE id = ?", (container_id,)).fetchone() is not None
            return self.db.execute("SELECT 1 FROM scoped_containers WHERE id = ? AND owner = ?",
                                   (container_id, owner)).fetchone() is not None

    def ids(self, owner):
        with self.lock:
            if owner is None:
                rows = self.db.execute("SELECT id FROM containers ORDER BY id")
            else:
                rows = self.db.execute("SELECT id FROM scoped_containers WHERE owner = ? ORDER BY id", (owner,))
            return [row[0] for row in rows]

    def add(self, container_id, owner):
        with self.lock, self.db:
            if owner is None:
                self.db.execute("INSERT INTO containers VALUES (?)", (container_id,))
            else:
                self.db.execute("INSERT INTO scoped_containers VALUES (?, ?)", (container_id, owner))

    def discard(self, container_id, owner):
        with self.lock, self.db:
            if owner is None:
                self.db.execute("DELETE FROM containers WHERE id = ?", (container_id,))
            else:
                self.db.execute("DELETE FROM scoped_containers WHERE id = ? AND owner = ?", (container_id, owner))

    def close(self):
        with self.lock:
            self.db.close()


class RepositoryContainers:
    def __init__(self, path, images):
        self.lock = threading.Lock()
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.execute("CREATE TABLE IF NOT EXISTS containers (id TEXT NOT NULL PRIMARY KEY, "
                        "owner TEXT NOT NULL, reference TEXT NOT NULL, image_id TEXT NOT NULL)")
        self.images = images

    def image(self, container_id, owner):
        with self.lock:
            row = self.db.execute("SELECT reference, image_id FROM containers WHERE id = ? AND owner = ?",
                                  (container_id, owner)).fetchone()
        return row if row and row[0] in self.images else None

    def contains(self, container_id, owner):
        return self.image(container_id, owner) is not None

    def ids(self, owner):
        with self.lock:
            rows = self.db.execute("SELECT id, reference FROM containers WHERE owner = ?", (owner,))
            return [container_id for container_id, reference in rows if reference in self.images]

    def add(self, container_id, owner, image):
        with self.lock, self.db:
            self.db.execute("INSERT INTO containers VALUES (?, ?, ?, ?)", (container_id, owner, *image))

    def discard(self, container_id, owner):
        with self.lock, self.db:
            self.db.execute("DELETE FROM containers WHERE id = ? AND owner = ?", (container_id, owner))

    def close(self):
        with self.lock:
            self.db.close()


def neutral(value):
    # The CLI serializes unused options as empty values, false, or zero.
    return value in (None, False, "", [], {})


def unique_pairs(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise Denied("duplicate JSON key")
    return result


def approved_create(body, images):
    config = json.loads(body, object_pairs_hook=unique_pairs)
    reference = config.pop("Image", None) if isinstance(config, dict) else None
    if not isinstance(reference, str) or reference not in images:
        raise Denied("use an approved image reference by digest", "image")

    host = config.pop("HostConfig", {})
    if not isinstance(host, dict):
        raise Denied("HostConfig must be an object")
    if host.pop("Runtime", "") not in ("", "sysbox-runc"):
        raise Denied("runtime override is disabled", "runtime")
    if host.pop("NetworkMode", "") not in ("", "default", "none"):
        raise Denied("network mode must be none", "network")
    for key, value in host.items():
        if not neutral(value) and (key not in HOST_DEFAULTS or value != HOST_DEFAULTS[key]):
            raise Denied(f"HostConfig.{key} is disabled", HOST_DENIALS.get(key, "host_option"))

    network = config.pop("NetworkingConfig", {})
    if not isinstance(network, dict) or network.keys() - {"EndpointsConfig"}:
        raise Denied("custom network configuration is disabled")
    endpoints = network.get("EndpointsConfig") or {}
    if not isinstance(endpoints, dict) or endpoints.keys() - {"default", "none"}:
        raise Denied("custom network endpoints are disabled")
    for endpoint in endpoints.values():
        if not isinstance(endpoint, dict) or not all(map(neutral, endpoint.values())):
            raise Denied("custom network endpoint options are disabled")

    output = {}
    for key, value in config.items():
        if neutral(value):
            continue
        if key in {"AttachStdout", "AttachStderr"} and value is True:
            # Docker CLI create sends these defaults. The gateway has no attach route.
            continue
        if (key in {"Cmd", "Entrypoint", "Env"} and isinstance(value, list)
                and all(isinstance(item, str) for item in value)):
            output[key] = value
        elif key in {"User", "WorkingDir"} and isinstance(value, str):
            output[key] = value
        else:
            raise Denied(f"container option {key} is disabled")

    output["Image"] = reference
    output["HostConfig"] = {"Runtime": "sysbox-runc", "NetworkMode": "none", "LogConfig": {"Type": "local"},
                            **RESOURCE_LIMITS}
    return output


class DockerConnection(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__("localhost", timeout=30)
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


def local_image_id(upstream, reference):
    connection = DockerConnection(upstream)
    try:
        connection.request("GET", f"/images/{quote(reference, safe='')}/json")
        response = connection.getresponse()
        if response.status == 404:
            raise MissingImage("the pinned image is not present")
        image = json.load(response) if response.status == 200 else {}
        image_id = image.get("Id", "")
        config = image.get("Config")
        if not re.fullmatch(IMAGE_ID, image_id) or not isinstance(config, dict) or config.get("Volumes"):
            raise ValueError("the approved image must be local and declare no anonymous volumes")
        return image_id
    finally:
        connection.close()


def apply_resource_limits(upstream, container_id):
    connection = DockerConnection(upstream)
    try:
        connection.request("POST", f"/containers/{container_id}/update", json.dumps(RESOURCE_LIMITS),
                           {"Content-Type": "application/json"})
        response = connection.getresponse()
        if response.status == 200:
            config = json.load(response)
            if isinstance(config, dict) and not config.get("Warnings"):
                return
    except (OSError, ValueError, http.client.HTTPException):
        pass
    finally:
        connection.close()
    raise Denied("could not enforce container resource limits", "resource_limits")


class PromotionSignatures:
    def __init__(self, proxy, base_url, reader, key):
        base = urlsplit(base_url)
        if (base.scheme != "https" or not base.hostname or base.netloc != base.hostname
                or base.fragment or base.query or not re.fullmatch(r"(/[A-Za-z0-9._-]+)*", base.path)
                or any(part in {".", ".."} for part in base.path.split("/"))):
            raise ValueError("invalid signature base URL")
        self.proxy = proxy
        self.host = base.hostname
        self.path = base.path
        self.tls = ssl.create_default_context(cafile="/etc/ssl/cert.pem")
        self.command = [reader, "--verify-image-signature", key]

    def download(self, reference):
        artifact = hashlib.sha256(reference.encode()).hexdigest() + ".sig"
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(10)
            sock.connect(self.proxy)
            target = f"{self.host}:443"
            sock.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode("ascii"))
            with http.client.HTTPResponse(sock, method="CONNECT") as tunnel:
                tunnel.begin()
                if tunnel.status != 200:
                    raise OSError("signature host unavailable")
            with self.tls.wrap_socket(sock, server_hostname=self.host) as tls:
                client = http.client.HTTPSConnection(self.host, timeout=10)
                client.sock = tls
                client.request("GET", f"{self.path}/{artifact}", headers={"Accept": "application/octet-stream"})
                with client.getresponse() as response:
                    if response.status != 200:
                        raise OSError("image signature unavailable")
                    return response.read(73)

    def verify(self, reference):
        try:
            signature = self.download(reference)
            subprocess.run([*self.command, reference], input=signature, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, timeout=5, check=True)
        except (OSError, ValueError, http.client.HTTPException, subprocess.SubprocessError) as error:
            raise Denied("image has no valid signature from the managed CI signer", "image_signature") from error


def pinned_repository(reference):
    repository, _, digest = reference.partition("@")
    if len(repository) > 509 or not re.fullmatch(IMAGE_ID, digest) or not REPOSITORY.fullmatch(repository):
        return None
    hostname, path = repository.split("/", 1)
    if len(hostname) > 253 or len(path) > 255:
        return None
    # Docker Hub inserts library/ into single-component names.
    if hostname in {"docker.io", "index.docker.io"} and "/" not in path:
        return None
    return repository


class GitHubApprovals:
    max_bytes = 128 * 1024
    freshness = 60

    def __init__(self, url, token_path):
        if len(url) > 2048 or not GITHUB_CONTENTS_URL.fullmatch(url):
            raise ValueError("invalid GitHub Contents API URL")
        parsed = urlsplit(url)
        if any(segment in {".", ".."} for segment in parsed.path.split("/")):
            raise ValueError("invalid GitHub Contents API path")
        self.target = parsed.path + ("?" + parsed.query if parsed.query else "")
        self.token_path = token_path
        self.tls = ssl.create_default_context(cafile="/etc/ssl/cert.pem")
        self.lock = threading.Lock()
        self.references = frozenset()
        self.etag = None
        self.valid_until = 0
        self.retry_after = 0

    def token(self):
        try:
            descriptor = os.open(self.token_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            return None
        with os.fdopen(descriptor, "rb") as secret:
            info = os.fstat(secret.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o600:
                raise ValueError("GitHub token must be a private service-owned file")
            token = re.fullmatch(rb"([A-Za-z0-9_]{1,512})(?:\r?\n)?", secret.read(515))
        if not token:
            raise ValueError("invalid GitHub token file")
        return token[1].decode("ascii")

    def refresh(self):
        headers = {"Accept": "application/vnd.github.raw+json", "User-Agent": "Aspis",
                   "X-GitHub-Api-Version": "2022-11-28", "Cache-Control": "no-cache"}
        token = self.token()
        if token:
            headers["Authorization"] = f"Bearer {token}"
        if self.etag:
            headers["If-None-Match"] = self.etag
        connection = http.client.HTTPSConnection("api.github.com", timeout=8, context=self.tls)
        try:
            connection.request("GET", self.target, headers=headers)
            with connection.getresponse() as response:
                if response.status == 304 and self.etag:
                    return
                if response.status != 200:
                    raise ValueError("GitHub rejected the approval-list request")
                data = response.read(self.max_bytes + 1)
                if len(data) > self.max_bytes:
                    raise ValueError("GitHub approval list is too large")
                references = {line for line in map(str.strip, data.decode("ascii").splitlines())
                              if line and not line.startswith("#")}
                if not all(pinned_repository(reference) for reference in references):
                    raise ValueError("GitHub approval list includes an invalid image reference")
                self.references = frozenset(references)
                etag = response.getheader("ETag", "")
                self.etag = etag if re.fullmatch(r'(?:W/)?"[!#-~]{1,256}"', etag) else None
        finally:
            connection.close()

    def require(self, reference):
        with self.lock:
            now = time.monotonic()
            if now >= self.valid_until:
                if now < self.retry_after:
                    raise Denied("GitHub image approvals are unavailable", "approvals_unavailable")
                try:
                    self.refresh()
                except (OSError, ValueError, http.client.HTTPException) as error:
                    self.retry_after = time.monotonic() + 5
                    raise Denied("GitHub image approvals are unavailable", "approvals_unavailable") from error
                self.valid_until = time.monotonic() + self.freshness
            if reference not in self.references:
                raise Denied("image digest is not in the GitHub approval list", "image_not_approved")


class RepositoryImages:
    def __init__(self, upstream, docker, prefixes, signatures=None, *, approvals=None, registry_hosts=()):
        self.upstream = upstream
        self.command = [docker, "--host", f"unix://{upstream}", "pull", "--quiet"]
        self.prefixes = prefixes
        self.signatures = signatures
        self.approvals = approvals
        self.registry_hosts = registry_hosts
        self.pulls = threading.BoundedSemaphore(2)

    def __contains__(self, reference):
        repository = pinned_repository(reference)
        if repository is None:
            return False
        if self.approvals is not None:
            hostname = repository.split("/", 1)[0]
            catalog_host = "registry-1.docker.io" if hostname in {"docker.io", "index.docker.io"} else hostname
            return catalog_host in self.registry_hosts
        return any(repository == prefix or repository.startswith(prefix + "/") for prefix in self.prefixes)

    def resolve(self, reference):
        if not self.pulls.acquire(blocking=False):
            raise Denied("too many image checks in progress; try again", "image_check_limit")
        try:
            if self.approvals is not None:
                self.approvals.require(reference)
                try:
                    image_id = local_image_id(self.upstream, reference)
                except MissingImage:
                    pass
                else:
                    self.approvals.require(reference)
                    return image_id
            if self.signatures is not None:
                self.signatures.verify(reference)
            subprocess.run([*self.command, reference], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, timeout=120, check=True)
            image_id = local_image_id(self.upstream, reference)
            if self.approvals is not None:
                self.approvals.require(reference)
            return image_id
        except Denied:
            raise
        except (OSError, subprocess.SubprocessError, ValueError, http.client.HTTPException) as error:
            raise Denied("approved digest could not be pulled and verified by Docker", "image_unavailable") from error
        finally:
            self.pulls.release()


class Gateway(ThreadingMixIn, UnixStreamServer):
    daemon_threads = True
    request_queue_size = 32

    def __init__(self, path, upstream, images, managed_policy=None,
                 ownership_path=None, ownership_dir=None, socket_gid=None, repository_images=None):
        self.upstream = upstream
        self.images = images
        self.repository_images = repository_images
        self.repository_store = None
        self.managed_policy = managed_policy
        self.peers = DarwinPeers(socket_gid) if socket_gid is not None else None
        self.limits = ConnectionLimits()
        self.audit = AuditLog()
        self.stores = {}
        try:
            if repository_images is not None:
                self.repository_store = RepositoryContainers(ownership_dir / "repository-containers.sqlite3",
                                                             repository_images)
                self.stores[None] = self.repository_store
            for reference in images:
                database = ownership_path
                if ownership_dir is not None:
                    digest = hashlib.sha256(reference.encode()).hexdigest()
                    database = ownership_dir / f"containers-{digest}.sqlite3"
                self.stores[reference] = ManagedContainers(database)
            super().__init__(path, Request)
        except Exception:
            self.close_stores()
            raise

    def store_for(self, container_id, owner):
        for store in self.stores.values():
            if store.contains(container_id, owner):
                return store
        return None

    def reject_connection(self, request, uid, status, reason):
        self.audit.event(uid, status, reason)
        description = "Forbidden" if status == 403 else "Service Unavailable"
        body = json.dumps({"message": f"Colima gateway: {description.lower()}"}).encode()
        response = (f"HTTP/1.0 {status} {description}\r\nContent-Type: application/json\r\n"
                    f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n").encode() + body
        try:
            request.setblocking(False)
            request.sendall(response)
        except OSError:
            pass
        finally:
            self.shutdown_request(request)

    def process_request(self, request, client_address):
        try:
            uid = self.peers.uid(request) if self.peers is not None else os.geteuid()
        except OSError:
            self.reject_connection(request, None, 403, "peer_identity")
            return
        if not self.limits.acquire(uid):
            self.reject_connection(request, uid, 503, "connection_limit")
            return
        try:
            super().process_request(request, uid)
        except Exception:
            self.limits.release(uid)
            raise

    def process_request_thread(self, request, uid):
        try:
            try:
                owner = self.peers.owner(uid) if self.peers is not None else None
            except (OSError, ValueError):
                self.reject_connection(request, uid, 403, "peer_identity")
                return
            if self.peers is not None and owner is None:
                self.reject_connection(request, uid, 403, "peer_group")
                return
            super().process_request_thread(request, (uid, owner))
        finally:
            self.limits.release(uid)

    def handle_error(self, request, client_address):
        uid = client_address[0] if isinstance(client_address, tuple) and client_address else None
        self.audit.event(uid, 500, "connection_error")

    def server_close(self):
        super().server_close()
        self.close_stores()

    def close_stores(self):
        for store in self.stores.values():
            store.close()
        self.stores.clear()


class Request(BaseHTTPRequestHandler):
    timeout = 10

    def address_string(self):
        return "local"

    def log_message(self, *_):
        pass

    def reply(self, status, data):
        payload = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(payload)

    def route(self):
        raw_path, _, raw_query = self.path.partition("?")
        match = TARGET.fullmatch(raw_path)
        lengths = self.headers.get_all("Content-Length", [])
        if not match or self.headers.get("Upgrade") or self.headers.get("Transfer-Encoding") or self.headers.get("Expect"):
            raise Denied("unsupported request framing or path")
        if lengths and (len(lengths) != 1 or not re.fullmatch(r"[0-9]{1,6}", lengths[0])):
            raise Denied("invalid Content-Length")
        length = int(lengths[0]) if lengths else 0
        if length > 131072:
            raise Denied("request body is too large")
        pairs = parse_qsl(raw_query, keep_blank_values=True, strict_parsing=True, max_num_fields=10, errors="strict")
        query = dict(pairs)
        if len(query) != len(pairs):
            raise Denied("duplicate query field")

        version, path = match.groups()
        method = self.command
        action = ""
        store = None
        container_id = None
        if method in {"GET", "HEAD"} and path == "/_ping" and not query:
            pass
        elif method == "GET" and path == "/containers/json" and query.keys() <= {"all"} and query.get("all", "0") in {"0", "1"}:
            action = "list"
        elif method == "POST" and path == "/containers/create" and query.keys() <= {"name"}:
            if "name" in query and not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}", query["name"]):
                raise Denied("invalid container name")
            owner = self.client_address[1]
            if owner is not None and "name" in query:
                prefix = hashlib.sha256(owner.encode()).hexdigest()[:24]
                query["name"] = f"aspis-{prefix}-{query['name']}"
            action = "create"
        else:
            match = CONTAINER.fullmatch(path)
            if not match:
                area = path.split("/", 2)[1]
                reason = f"route_{area}" if area in API_AREAS else "route"
                raise Denied("operation is outside the managed endpoint", reason)
            container_id, operation = match.groups()
            store = self.server.store_for(container_id, self.client_address[1])
            if store is None:
                raise Denied("use a full ID created by your account through this endpoint", "ownership")
            query = self.container_query(method, operation, query)
            if method == "DELETE":
                action = "remove"
            elif operation == "wait":
                action = "wait"
            elif operation == "start":
                action = "start"

        if action == "create":
            if not length or self.headers.get_content_type() != "application/json":
                raise Denied("container create requires a JSON object")
            raw_body = self.rfile.read(length)
            if len(raw_body) != length:
                raise Denied("incomplete request body")
            body = approved_create(raw_body, self.server.repository_images or self.server.images)
            store = self.server.repository_store or self.server.stores[body["Image"]]
        elif length:
            raise Denied("this operation does not accept a body")
        else:
            body = None
        target = (version or "") + path + ("?" + urlencode(query) if query else "")
        return target, body, action, store, container_id

    @staticmethod
    def container_query(method, operation, query):
        if (method, operation) in {("GET", "json"), ("POST", "start")} and not query:
            return query
        if method == "POST" and operation == "wait" and query == {"condition": "next-exit"}:
            return query
        if method == "POST" and operation == "stop":
            if not query or query.keys() == {"t"} and re.fullmatch(r"[0-9]{1,2}", query["t"]):
                return query
        if (method == "DELETE" and operation is None
                and query.keys() <= {"force", "v"} and set(query.values()) <= {"0", "1"}):
            return query
        if method == "GET" and operation == "logs":
            tail = query.pop("tail", "all")
            if (query.keys() <= {"stdout", "stderr", "timestamps", "follow"}
                    and set(query.values()) <= {"0", "1"} and query.get("follow", "0") == "0"):
                if tail == "all":
                    return {**query, "tail": "1000"}
                if re.fullmatch(r"[0-9]{1,4}", tail) and int(tail) <= 1000:
                    return {**query, "tail": tail}
        raise Denied("container operation or options are disabled")

    def forward_body(self, response, waiting):
        if not waiting or response.isclosed():
            self.copy_body(response)
            return

        # Docker sends a wait before start and closes it after a detached run.
        # Interrupt the upstream read when that client connection goes away.
        done = threading.Event()
        with socket.socket(fileno=os.dup(response.fileno())) as backend:
            def watch_client():
                try:
                    while not done.is_set():
                        if select.select([self.connection], [], [], 0.25)[0]:
                            backend.shutdown(socket.SHUT_RDWR)
                            return
                except OSError:
                    pass

            watcher = threading.Thread(target=watch_client, daemon=True)
            watcher.start()
            try:
                self.copy_body(response)
            finally:
                done.set()
                watcher.join()

    def copy_body(self, response):
        while chunk := response.read1(65536):
            self.wfile.write(chunk)

    def proxy(self):
        uid, owner = self.client_address
        try:
            target, body, action, store, container_id = self.route()
            self.check_policy()
            image = None
            if store is not None and store is self.server.repository_store and action in {"create", "start"}:
                if action == "create":
                    reference, original_id = body["Image"], None
                else:
                    record = store.image(container_id, owner)
                    if record is None:
                        raise Denied("container is no longer managed by this account", "ownership")
                    reference, original_id = record
                resolved_id = self.server.repository_images.resolve(reference)
                self.check_policy()
                if original_id is not None and original_id != resolved_id:
                    raise Denied("registry digest no longer resolves to the original image", "image_unavailable")
                image = reference, resolved_id
            if action == "start":
                apply_resource_limits(self.server.upstream, container_id)
                self.check_policy()
            if action == "create":
                body["Image"] = image[1] if image else self.server.images[body["Image"]]
                body = json.dumps(body).encode()
        except (ValueError, RecursionError) as error:
            message = str(error) if isinstance(error, Denied) else "invalid request"
            self.server.audit.event(uid, 403, error.reason if isinstance(error, Denied) else "malformed")
            self.reply(403, {"message": f"Colima gateway: {message}"})
            return

        if action == "list":
            ids = sorted({container_id for database in self.server.stores.values()
                          for container_id in database.ids(owner)})
            if not ids:
                self.reply(200, [])
                return
            target += ("&" if "?" in target else "?") + urlencode({"filters": json.dumps({"id": ids})})

        waiting = action == "wait"
        if waiting and not self.server.limits.acquire(uid, wait=True):
            self.server.audit.event(uid, 503, "wait_limit")
            self.reply(503, {"message": "Colima gateway: too many waiting requests"})
            return
        upstream = DockerConnection(self.server.upstream)
        sent = False
        try:
            headers = {"Content-Type": "application/json"} if body is not None else {}
            upstream.request(self.command, target, body=body, headers=headers)
            response = upstream.getresponse()
            if action == "create" and response.status == 201:
                result = json.load(response)
                container_id = result.get("Id", "")
                if not re.fullmatch(CONTAINER_ID, container_id):
                    raise ValueError("invalid container ID from Docker")
                if image is None:
                    store.add(container_id, owner)
                else:
                    store.add(container_id, owner, image)
                self.server.audit.event(uid, 201, "container_created")
                self.reply(201, result)
                return
            if action == "remove" and response.status == 204:
                store.discard(container_id, owner)
            self.send_response(response.status)
            for key, value in response.getheaders():
                if key.lower() in RESPONSE_HEADERS:
                    self.send_header(key, value)
            self.end_headers()
            sent = True
            if self.command != "HEAD":
                self.forward_body(response, waiting)
        except (OSError, ValueError, http.client.HTTPException, sqlite3.Error):
            if not sent:
                self.reply(502, {"message": "Colima gateway: Docker Engine connection failed"})
        finally:
            upstream.close()
            if waiting:
                self.server.limits.release(uid, wait=True)

    def check_policy(self):
        policy = self.server.managed_policy
        if policy is not None and not policy.matches():
            raise Denied("forced policy is unavailable or changed; restart with the current policy", "managed_policy")

    do_GET = do_HEAD = do_POST = do_DELETE = proxy


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("listen")
    parser.add_argument("engine")
    parser.add_argument("images", nargs="*")
    parser.add_argument("--repository-prefix", action="append", default=[])
    parser.add_argument("--docker-cli", type=Path)
    parser.add_argument("--signature", nargs=2, metavar=("BASE_URL", "PUBLIC_KEY"))
    parser.add_argument("--managed-policy", nargs=2, type=Path, metavar=("READER", "APPLIED_POLICY"))
    parser.add_argument("--service-policy", action="store_true")
    storage = parser.add_mutually_exclusive_group()
    storage.add_argument("--ownership-db", type=Path)
    storage.add_argument("--ownership-dir", type=Path)
    parser.add_argument("--socket-gid", type=int)
    args = parser.parse_args()
    if (len(args.images) > 16 or len(set(args.images)) != len(args.images)
            or not all(re.fullmatch(rf"[^@]+@{IMAGE_ID}", image) for image in args.images)):
        parser.error("provide 1–16 distinct image references pinned by SHA-256 digest")
    if args.ownership_db is not None and len(args.images) != 1:
        parser.error("use --ownership-dir to persist ownership for multiple images")
    if args.service_policy and not args.managed_policy:
        parser.error("--service-policy requires --managed-policy")
    if args.socket_gid is not None and not 0 <= args.socket_gid < 2**32:
        parser.error("socket group ID is out of range")
    reader_args = ("--read-service",) if args.service_policy else ()
    managed_policy = ManagedPolicy(*args.managed_policy, reader_args=reader_args) if args.managed_policy else None
    if managed_policy is not None and not managed_policy.matches():
        sys.exit("Colima gateway: forced policy is unavailable or changed")
    service_policy = json.loads(managed_policy.applied) if args.service_policy else {}
    signed_policy = service_policy.get("version") == 4
    github_policy = service_policy.get("version") == 5
    if github_policy or args.repository_prefix:
        if (args.images or not args.service_policy or args.ownership_dir is None or args.socket_gid is None
                or args.docker_cli is None or not args.docker_cli.is_absolute()
                or github_policy and args.repository_prefix
                or len(args.repository_prefix) > 16
                or not all(REPOSITORY.fullmatch(prefix) for prefix in args.repository_prefix)):
            parser.error("dynamic approvals require the managed service, ownership directory, socket group and Docker CLI")
    elif not args.images or args.docker_cli is not None:
        parser.error("provide approved digest pins or a managed image policy")
    if signed_policy != bool(args.signature) or (signed_policy and not args.repository_prefix):
        parser.error("signed repository policy requires its managed CI signer and signature URL")
    signatures = None
    if signed_policy:
        proxy = os.environ.get("ASPIS_PROXY_SOCKET")
        if not proxy:
            parser.error("signed repository policy requires the host egress proxy")
        signatures = PromotionSignatures(proxy, args.signature[0], args.managed_policy[0], args.signature[1])
    os.umask(0o177)
    images = {image: local_image_id(args.engine, image) for image in args.images}
    approvals = None
    if github_policy:
        approvals = GitHubApprovals(service_policy["approvedImagesURL"], args.ownership_dir / "github-contents-token")
    repositories = None
    if github_policy or args.repository_prefix:
        repositories = RepositoryImages(args.engine, args.docker_cli, args.repository_prefix, signatures,
                                        approvals=approvals, registry_hosts=service_policy.get("registryHosts", []))
    with Gateway(args.listen, args.engine, images, managed_policy, args.ownership_db,
                 args.ownership_dir, args.socket_gid, repository_images=repositories) as gateway:
        if args.socket_gid is not None:
            os.chown(args.listen, -1, args.socket_gid)
            os.chmod(args.listen, 0o660)
        gateway.serve_forever()
