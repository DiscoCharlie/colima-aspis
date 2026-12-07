"""Tests for service/socket-relay.py bidirectional Unix socket forwarding."""

import importlib.util
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
RELAY_PATH = REPO / "service" / "socket-relay.py"

spec = importlib.util.spec_from_file_location("socket_relay", RELAY_PATH)
socket_relay = importlib.util.module_from_spec(spec)
spec.loader.exec_module(socket_relay)


class SocketRelayTests(unittest.TestCase):
    def test_bidirectional_forwarding_and_clean_shutdown(self):
        with tempfile.TemporaryDirectory() as tmp:
            upstream_path = Path(tmp) / "raw.sock"
            listen_path = Path(tmp) / "front.sock"

            upstream_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            upstream_srv.bind(str(upstream_path))
            upstream_srv.listen(4)

            def echo_once():
                conn, _ = upstream_srv.accept()
                try:
                    data = conn.recv(4096)
                    conn.sendall(b"echo:" + data)
                finally:
                    conn.close()

            echo_thread = threading.Thread(target=echo_once, daemon=True)
            echo_thread.start()

            stop_event = threading.Event()
            relay_thread = threading.Thread(
                target=socket_relay.serve,
                args=(listen_path, upstream_path, None, stop_event),
                daemon=True,
            )
            relay_thread.start()

            deadline = time.monotonic() + 5.0
            while not listen_path.exists() and time.monotonic() < deadline:
                time.sleep(0.05)
            self.assertTrue(listen_path.exists())

            client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                client.connect(str(listen_path))
                client.sendall(b"docker-ping")
                client.shutdown(socket.SHUT_WR)
                reply = client.recv(4096)
            finally:
                client.close()

            self.assertEqual(reply, b"echo:docker-ping")

            stop_event.set()
            relay_thread.join(timeout=5.0)
            upstream_srv.close()
            self.assertFalse(listen_path.exists())


if __name__ == "__main__":
    unittest.main()
