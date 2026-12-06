import contextlib
import importlib.util
import io
import json
import os
import socket
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from socketserver import UnixStreamServer
from urllib.parse import parse_qs, urlsplit
from unittest.mock import Mock, patch


source = Path(__file__).resolve().parents[1] / "docker-gateway.py"
spec = importlib.util.spec_from_file_location("docker_gateway", source)
gateway = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gateway)

IMAGE = "docker.io/library/alpine@sha256:" + "a" * 64
LEGACY = "0" * 64


class Engine(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def reply(self, code, data):
        body = json.dumps(data).encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        self.server.creates.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
        self.server.names.append(parse_qs(urlsplit(self.path).query)["name"][0])
        self.reply(201, {"Id": f"{len(self.server.names):064x}"})

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/containers/json":
            ids = json.loads(parse_qs(url.query)["filters"][0])["id"]
            self.reply(200, [{"Id": container_id} for container_id in ids])
        else:
            self.reply(200, {"Id": url.path.split("/")[-2]})


def serve(server):
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    thread.start()
    return server


class EndpointAccessTest(unittest.TestCase):
    def running_server(self, server):
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return serve(server)

    @unittest.skipUnless(sys.platform == "darwin", "Darwin kernel membership check")
    def test_real_kernel_peer_identity(self):
        peers = gateway.DarwinPeers(os.getgid())
        client, server = socket.socketpair()
        with client, server:
            uid = peers.uid(server)
            self.assertEqual(uid, os.getuid())
            self.assertRegex(peers.owner(uid), r"^[a-f0-9]{32}$")

    def test_wait_capacity_leaves_room_for_control_requests(self):
        limits = gateway.ConnectionLimits(connections=4, per_user=2, waits=2, waits_per_user=1)
        self.assertTrue(limits.acquire(10, wait=True))
        self.assertTrue(limits.acquire(20, wait=True))
        self.assertFalse(limits.acquire(10, wait=True))
        self.assertFalse(limits.acquire(30, wait=True))
        self.assertTrue(limits.acquire(10))
        self.assertTrue(limits.acquire(10))
        self.assertFalse(limits.acquire(10))
        self.assertTrue(limits.acquire(20))
        limits.release(10, wait=True)
        self.assertTrue(limits.acquire(30, wait=True))
        limits.release(10)
        self.assertTrue(limits.acquire(10))

    def test_repository_boundaries_require_fully_qualified_pinned_images(self):
        images = gateway.RepositoryImages("/unused", "/unused", ["registry.example.org/approved", "docker.io/team"])
        digest = "@sha256:" + "a" * 64
        for repository in ("registry.example.org/approved", "registry.example.org/approved/team/image", "docker.io/team/app"):
            self.assertIn(repository + digest, images)
        for repository in ("registry.example.org/approved-other/image", "registry.example.org/approved/../image",
                           "registry.example.org:5000/approved/image", "docker.io/team", "index.docker.io/team/app",
                           "registry.example.org/approved/image:latest"):
            self.assertNotIn(repository + digest, images)

    def test_repository_rejects_invalid_signature_before_docker_pull(self):
        verifier = Mock()
        verifier.verify.side_effect = gateway.Denied("untrusted fixture", "image_signature")
        images = gateway.RepositoryImages("/unused", "/unused", ["docker.io/library"], verifier)
        with patch.object(gateway.subprocess, "run") as docker:
            with self.assertRaisesRegex(gateway.Denied, "untrusted fixture"):
                images.resolve(IMAGE)
            docker.assert_not_called()
        verifier.verify.assert_called_once_with(IMAGE)

    def test_engine_warning_prevents_start_when_resource_limit_was_discarded(self):
        request = Mock(spec=gateway.Request)
        request.client_address = (101, "a" * 32)
        request.route.return_value = (f"/containers/{LEGACY}/start", None, "start", None, LEGACY)
        request.server = Mock(repository_store=None, upstream="/unused")
        response = io.BytesIO(b'{"Warnings":["Your kernel does not support swap limit capabilities."]}')
        response.status = 200
        with patch.object(gateway, "DockerConnection") as connect:
            connect.return_value.getresponse.return_value = response
            gateway.Request.proxy(request)
            connect.return_value.request.assert_called_once()
            self.assertEqual(connect.return_value.request.call_args.args[1], f"/containers/{LEGACY}/update")
        request.server.audit.event.assert_called_once_with(101, 403, "resource_limits")
        self.assertEqual(request.reply.call_args.args[0], 403)

    def test_gateway_separates_two_accounts_and_hides_legacy_rows(self):
        work = Path(self.enterContext(tempfile.TemporaryDirectory(dir="/tmp", prefix="aspis-access.")))
        engine_socket, front = work / "engine", work / "front"
        engine = self.running_server(UnixStreamServer(str(engine_socket), Engine))
        engine.names = []
        engine.creates = []
        peer = Mock()
        peer.uid.return_value = 101
        peer.owner.side_effect = {101: "a" * 32, 102: "b" * 32, 103: None}.get
        with patch.object(gateway, "DarwinPeers", return_value=peer):
            endpoint = self.running_server(gateway.Gateway(str(front), str(engine_socket),
                                                           {IMAGE: "sha256:" + "b" * 64}, socket_gid=20))
        endpoint.stores[IMAGE].add(LEGACY, None)

        def request(method, path, data=None):
            connection = gateway.DockerConnection(str(front))
            try:
                body = json.dumps(data) if data is not None else None
                connection.request(method, path, body, {"Content-Type": "application/json"})
                response = connection.getresponse()
                return response.status, json.load(response)
            finally:
                connection.close()

        with contextlib.redirect_stderr(io.StringIO()) as audit:
            status, first = request("POST", "/containers/create?name=dev", {"Image": IMAGE})
            self.assertEqual(status, 201)
            peer.uid.return_value = 102
            status, second = request("POST", "/containers/create?name=dev", {
                "Image": IMAGE, "AttachStdout": True, "AttachStderr": True,
            })
            self.assertEqual(status, 201)
            self.assertNotEqual(engine.names[0], engine.names[1])
            self.assertNotIn("AttachStdout", engine.creates[1])
            self.assertNotIn("AttachStderr", engine.creates[1])
            self.assertEqual(request("GET", "/containers/json?all=1"), (200, [second]))
            self.assertEqual(request("GET", f"/containers/{first['Id']}/json")[0], 403)
            self.assertEqual(request("DELETE", f"/containers/{LEGACY}")[0], 403)
            self.assertEqual(request("POST", f"/containers/{first['Id']}/start")[0], 403)
            self.assertEqual(request("POST", "/containers/create", {"Image": "audit-secret-marker"})[0], 403)
            peer.uid.return_value = 103
            self.assertEqual(request("GET", "/containers/json")[0], 403)
        self.assertIn('"reason": "ownership"', audit.getvalue())
        self.assertIn('"reason": "peer_group"', audit.getvalue())
        self.assertNotIn("audit-secret-marker", audit.getvalue())
        self.assertNotIn(first["Id"], audit.getvalue())
