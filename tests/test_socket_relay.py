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

    def test_connection_limit_denies_excess_clients(self):
        with tempfile.TemporaryDirectory() as tmp:
            upstream_path = Path(tmp) / "raw.sock"
            listen_path = Path(tmp) / "front.sock"

            upstream_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            upstream_srv.bind(str(upstream_path))
            upstream_srv.listen(4)

            release_hold = threading.Event()

            def hold_first():
                conn, _ = upstream_srv.accept()
                try:
                    release_hold.wait(timeout=5.0)
                finally:
                    conn.close()

            threading.Thread(target=hold_first, daemon=True).start()

            stop_event = threading.Event()
            relay_thread = threading.Thread(
                target=socket_relay.serve,
                args=(listen_path, upstream_path, None, stop_event, 1),
                daemon=True,
            )
            relay_thread.start()

            deadline = time.monotonic() + 5.0
            while not listen_path.exists() and time.monotonic() < deadline:
                time.sleep(0.05)

            c1 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            c2 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                c1.connect(str(listen_path))
                time.sleep(0.1)
                c2.connect(str(listen_path))
                c2.settimeout(2.0)
                # Excess connection is closed immediately by the relay.
                self.assertEqual(c2.recv(64), b"")
            finally:
                release_hold.set()
                c1.close()
                c2.close()
                stop_event.set()
                relay_thread.join(timeout=5.0)
                upstream_srv.close()


if __name__ == "__main__":
    unittest.main()
