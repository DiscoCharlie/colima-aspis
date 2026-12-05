#!/usr/bin/env python3
"""Restricted Docker endpoint for one disposable Colima VM."""

import argparse
import http.client
import json
import os
import re
import socket
import sqlite3
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from socketserver import ThreadingMixIn, UnixStreamServer
from urllib.parse import parse_qsl, quote, urlencode


IMAGE_ID = r"sha256:[a-f0-9]{64}"
CONTAINER_ID = r"[a-f0-9]{64}"
TARGET = re.compile(r"(/v1\.[0-9]{1,3})?(/[a-zA-Z0-9/_.-]+)")
CONTAINER = re.compile(rf"/containers/({CONTAINER_ID})(?:/(json|logs|start|wait|stop))?")
RESPONSE_HEADERS = {"api-version", "content-type", "docker-experimental", "ostype"}
HOST_DEFAULTS = {
    "ConsoleSize": [0, 0],
    "LogConfig": {"Type": "", "Config": {}},
    "MemorySwappiness": -1,
    "RestartPolicy": {"Name": "no", "MaximumRetryCount": 0},
}


class Denied(ValueError):
    pass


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

    def contains(self, container_id):
        with self.lock:
            return self.db.execute("SELECT 1 FROM containers WHERE id = ?", (container_id,)).fetchone() is not None

    def ids(self):
        with self.lock:
            return [row[0] for row in self.db.execute("SELECT id FROM containers ORDER BY id")]

    def add(self, container_id):
        with self.lock, self.db:
            self.db.execute("INSERT INTO containers VALUES (?)", (container_id,))

    def discard(self, container_id):
        with self.lock, self.db:
            self.db.execute("DELETE FROM containers WHERE id = ?", (container_id,))


def neutral(value):
    # The CLI serializes unused options as empty values, false, or zero.
    return value in (None, False, "", [], {})


def unique_pairs(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise Denied("duplicate JSON key")
    return result


def approved_create(body, image_ref, image_id):
    config = json.loads(body, object_pairs_hook=unique_pairs)
    if not isinstance(config, dict) or config.pop("Image", None) != image_ref:
        raise Denied("use the approved image reference by digest")

    host = config.pop("HostConfig", {})
    if not isinstance(host, dict):
        raise Denied("HostConfig must be an object")
    if host.pop("Runtime", "") not in ("", "sysbox-runc"):
        raise Denied("runtime override is disabled")
    if host.pop("NetworkMode", "") not in ("", "default", "none"):
        raise Denied("network mode must be none")
    for key, value in host.items():
        if not neutral(value) and (key not in HOST_DEFAULTS or value != HOST_DEFAULTS[key]):
            raise Denied(f"HostConfig.{key} is disabled")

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
        if (key in {"Cmd", "Entrypoint", "Env"} and isinstance(value, list)
                and all(isinstance(item, str) for item in value)):
            output[key] = value
        elif key in {"User", "WorkingDir"} and isinstance(value, str):
            output[key] = value
        else:
            raise Denied(f"container option {key} is disabled")

    output["Image"] = image_id
    output["HostConfig"] = {"Runtime": "sysbox-runc", "NetworkMode": "none", "LogConfig": {"Type": "local"}}
    return json.dumps(output).encode()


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
        image = json.load(response) if response.status == 200 else {}
        image_id = image.get("Id", "")
        config = image.get("Config")
        if not re.fullmatch(IMAGE_ID, image_id) or not isinstance(config, dict) or config.get("Volumes"):
            raise ValueError("the approved image must be local and declare no anonymous volumes")
        return image_id
    finally:
        connection.close()


class Gateway(ThreadingMixIn, UnixStreamServer):
    daemon_threads = True

    def __init__(self, path, upstream, image, image_id, managed_policy=None, ownership_path=None):
        self.upstream = upstream
        self.image = image
        self.image_id = image_id
        self.managed_policy = managed_policy
        self.containers = ManagedContainers(ownership_path)
        super().__init__(path, Request)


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
        if method in {"GET", "HEAD"} and path == "/_ping" and not query:
            pass
        elif method == "GET" and path == "/containers/json" and query.keys() <= {"all"} and query.get("all", "0") in {"0", "1"}:
            action = "list"
        elif method == "POST" and path == "/containers/create" and query.keys() <= {"name"}:
            if "name" in query and not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}", query["name"]):
                raise Denied("invalid container name")
            action = "create"
        else:
            match = CONTAINER.fullmatch(path)
            if not match:
                raise Denied("operation is outside the managed endpoint")
            container_id, operation = match.groups()
            if not self.server.containers.contains(container_id):
                raise Denied("use a full ID created by this endpoint")
            query = self.container_query(method, operation, query)
            if method == "DELETE":
                action = "remove"

        if action == "create":
            if not length or self.headers.get_content_type() != "application/json":
                raise Denied("container create requires a JSON object")
            raw_body = self.rfile.read(length)
            if len(raw_body) != length:
                raise Denied("incomplete request body")
            body = approved_create(raw_body, self.server.image, self.server.image_id)
        elif length:
            raise Denied("this operation does not accept a body")
        else:
            body = None
        target = (version or "") + path + ("?" + urlencode(query) if query else "")
        return target, body, action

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

    def proxy(self):
        try:
            managed_policy = self.server.managed_policy
            if managed_policy is not None and not managed_policy.matches():
                raise Denied("forced policy is unavailable or changed; restart with the current policy")
            target, body, action = self.route()
        except (ValueError, RecursionError) as error:
            message = str(error) if isinstance(error, Denied) else "invalid request"
            self.reply(403, {"message": f"Colima gateway: {message}"})
            return

        if action == "list":
            ids = self.server.containers.ids()
            if not ids:
                self.reply(200, [])
                return
            target += ("&" if "?" in target else "?") + urlencode({"filters": json.dumps({"id": ids})})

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
                self.server.containers.add(container_id)
                self.reply(201, result)
                return
            if action == "remove" and response.status == 204:
                self.server.containers.discard(target.split("?", 1)[0].rsplit("/", 1)[1])
            self.send_response(response.status)
            for key, value in response.getheaders():
                if key.lower() in RESPONSE_HEADERS:
                    self.send_header(key, value)
            self.end_headers()
            sent = True
            if self.command != "HEAD":
                while chunk := response.read1(65536):
                    self.wfile.write(chunk)
        except (OSError, ValueError, http.client.HTTPException, sqlite3.Error):
            if not sent:
                self.reply(502, {"message": "Colima gateway: Docker Engine connection failed"})
        finally:
            upstream.close()

    do_GET = do_HEAD = do_POST = do_DELETE = proxy


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("listen")
    parser.add_argument("engine")
    parser.add_argument("image")
    parser.add_argument("--managed-policy", nargs=2, type=Path, metavar=("READER", "APPLIED_POLICY"))
    parser.add_argument("--service-policy", action="store_true")
    parser.add_argument("--ownership-db", type=Path)
    parser.add_argument("--socket-gid", type=int)
    args = parser.parse_args()
    if not re.fullmatch(rf"[^@]+@{IMAGE_ID}", args.image):
        parser.error("image must be a reference pinned by SHA-256 digest")
    if args.service_policy and not args.managed_policy:
        parser.error("--service-policy requires --managed-policy")
    reader_args = ("--read-service",) if args.service_policy else ()
    managed_policy = ManagedPolicy(*args.managed_policy, reader_args=reader_args) if args.managed_policy else None
    if managed_policy is not None and not managed_policy.matches():
        sys.exit("Colima gateway: forced policy is unavailable or changed")
    os.umask(0o177)
    with Gateway(args.listen, args.engine, args.image, local_image_id(args.engine, args.image),
                 managed_policy, args.ownership_db) as gateway:
        if args.socket_gid is not None:
            os.chown(args.listen, -1, args.socket_gid)
            os.chmod(args.listen, 0o660)
        gateway.serve_forever()
