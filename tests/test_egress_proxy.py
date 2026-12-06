import importlib.util
import unittest
from pathlib import Path
from unittest.mock import patch


source = Path(__file__).resolve().parents[1] / "network/egress-proxy.py"
spec = importlib.util.spec_from_file_location("aspis_egress", source)
egress = importlib.util.module_from_spec(spec)
spec.loader.exec_module(egress)


class EgressRoutesTest(unittest.TestCase):
    def test_only_default_route_and_its_cached_host_routes_are_accepted(self):
        default = {"destination": "default", "flags": "<UP,GATEWAY>", "gateway": "192.168.0.1", "interface": "en0"}
        clone = dict(default, destination="1.1.1.1", flags="<UP,GATEWAY,HOST,WASCLONED>")
        for route in (default, clone):
            with patch.object(egress, "route_for", side_effect=[route, default]):
                self.assertTrue(egress.via_default_route("1.1.1.1"))
        for route in (dict(clone, interface="utun1"), dict(clone, gateway="192.168.0.2"),
                      dict(clone, flags="<UP,HOST,LLINFO>"), dict(clone, flags="<UP,GATEWAY,HOST,STATIC>")):
            with patch.object(egress, "route_for", side_effect=[route, default]):
                self.assertFalse(egress.via_default_route("1.1.1.1"))

    def test_approved_name_cannot_resolve_to_a_private_socket(self):
        endpoint = (egress.socket.AF_INET, egress.socket.SOCK_STREAM, 6, "", ("192.168.0.15", 443))
        with patch.object(egress.socket, "getaddrinfo", return_value=[endpoint]), \
             patch.object(egress.socket, "socket") as destination:
            with self.assertRaisesRegex(OSError, "no approved public route"):
                egress.dial_public("registry.example.com")
        destination.assert_not_called()
