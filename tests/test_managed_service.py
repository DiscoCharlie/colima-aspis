import importlib.util
import json
import socket
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, patch


source = Path(__file__).resolve().parents[1] / "service/aspis-service.py"
spec = importlib.util.spec_from_file_location("aspis_service", source)
service = importlib.util.module_from_spec(spec)
spec.loader.exec_module(service)


def service_policy(digest="a", hosts=("registry-1.docker.io",)):
    return json.dumps({
        "version": 1,
        "approvedImage": "docker.io/library/alpine@sha256:" + digest * 64,
        "registryHosts": list(hosts),
    }).encode()


def image_list_policy(*digests):
    return json.dumps({
        "version": 2,
        "approvedImages": ["docker.io/library/alpine@sha256:" + digest * 64 for digest in digests],
        "registryHosts": ["registry-1.docker.io"],
    }).encode()


class ManagedServiceTest(unittest.TestCase):
    def setUp(self):
        work = self.enterContext(tempfile.TemporaryDirectory(prefix="aspis-test-", dir="/tmp"))
        self.state = Path(work)
        self.front = self.state / "front.sock"
        self.profile = self.state / "aspis"
        self.profile.mkdir()
        (self.profile / "colima.yaml").write_text("runtime: docker\n")
        self.env = {"COLIMA_HOME": work}

        self.enterContext(patch.multiple(service, INSTALL=self.state, STATE=self.state, SOCKET=self.front))
        self.enterContext(patch.object(service, "STOP", Mock(**{"is_set.return_value": False, "wait.return_value": False})))
        self.prepare = self.enterContext(patch.object(service, "prepare"))
        self.policy = self.enterContext(patch.object(service, "read_policy"))
        self.stop = self.enterContext(patch.object(service.subprocess, "run", return_value=SimpleNamespace(returncode=0)))

    def assert_vm_stopped_with_data(self):
        self.stop.assert_called_once()
        self.assertEqual(self.stop.call_args.args[0][1:], ["stop", "aspis"])
        self.assertTrue((self.profile / "colima.yaml").exists())

    def test_missing_policy_removes_stale_endpoint_without_preparing_vm(self):
        with socket.socket(socket.AF_UNIX) as stale_socket:
            stale_socket.bind(str(self.front))
        self.policy.return_value = b""
        with self.assertRaisesRegex(ValueError, "policy is unavailable"):
            service.serve(self.env, 20)
        self.prepare.assert_not_called()
        self.assertFalse(self.front.exists())
        self.assert_vm_stopped_with_data()

    def test_image_rotation_withdraws_endpoint_before_terminating_gateway(self):
        policy = image_list_policy("a", "b")
        self.policy.side_effect = [policy, policy, image_list_policy("a")]
        events = []
        with socket.socket(socket.AF_UNIX) as live_socket:
            gateway = MagicMock()
            gateway.poll.return_value = None
            gateway.__enter__.return_value = gateway

            def start(*args, **kwargs):
                live_socket.bind(str(self.front))
                command = args[0]
                self.assertIn("--service-policy", command)
                self.assertEqual(command[5:7], json.loads(policy)["approvedImages"])
                self.assertIn("--ownership-dir", command)
                return gateway

            def terminate(_):
                self.assertFalse(self.front.exists())
                events.append("gateway terminated")

            def stop(*args, **kwargs):
                self.assertEqual(events, ["gateway terminated"])
                return SimpleNamespace(returncode=0)

            self.stop.side_effect = stop
            gateway.send_signal.side_effect = terminate
            with patch.object(service.subprocess, "Popen", side_effect=start):
                with self.assertRaisesRegex(ValueError, "changed or was withdrawn"):
                    service.serve(self.env, 20)
        self.assert_vm_stopped_with_data()
        self.assertEqual((self.state / "applied-registry-hosts").read_text(), "registry-1.docker.io\n")
        self.assertEqual((self.state / "applied-service-policy.json").read_bytes(), policy)

    def test_legacy_policy_still_prepares_a_single_approval(self):
        images, prefixes, hosts = service.policy_inputs(service_policy())
        self.assertEqual(prefixes, [])
        self.assertEqual(images, ["docker.io/library/alpine@sha256:" + "a" * 64])
        self.assertEqual(hosts, "registry-1.docker.io\n")

    def test_repository_policy_starts_gateway_without_preloading_images(self):
        prefixes = ["registry.example.org/approved"]
        policy = json.dumps({"version": 3, "registryHosts": ["registry.example.org"],
                             "approvedRepositoryPrefixes": prefixes}).encode()
        self.policy.side_effect = [policy, policy, b""]
        gateway = MagicMock()
        gateway.__enter__.return_value = gateway
        gateway.poll.return_value = None
        with patch.object(service.subprocess, "Popen", return_value=gateway) as start:
            with self.assertRaisesRegex(ValueError, "changed or was withdrawn"):
                service.serve(self.env, 20)
        self.assertEqual(self.prepare.call_args.args[2], [])
        command = start.call_args.args[0]
        self.assertEqual(command[5], "--managed-policy")
        self.assertEqual(command[-4:], ["--docker-cli", service.TOOLS / "docker",
                                        "--repository-prefix", prefixes[0]])
        self.assert_vm_stopped_with_data()

    def test_signer_snapshot_is_applied_before_the_gateway_starts(self):
        signer = "fixture key from the native reader"
        base_url = "https://registry.example.org/signatures"
        policy = json.dumps({"version": 4, "registryHosts": ["registry.example.org"],
                             "approvedRepositoryPrefixes": ["registry.example.org/approved"],
                             "trustedSignerPublicKey": signer, "signatureBaseURL": base_url}).encode()
        self.policy.side_effect = [policy, policy, b""]
        process = MagicMock()
        process.__enter__.return_value = process
        process.poll.return_value = None

        def start(command, **_):
            key_path = self.state / "trusted-signer.pem"
            self.assertEqual(command[-3:], ["--signature", base_url, key_path])
            self.assertEqual(key_path.read_text(), signer)
            return process

        with patch.object(service.subprocess, "Popen", side_effect=start):
            with self.assertRaisesRegex(ValueError, "changed or was withdrawn"):
                service.serve(self.env, 20)
        self.assert_vm_stopped_with_data()

    def test_github_policy_opens_a_managed_gateway_without_preloading_images(self):
        policy = json.dumps({"version": 5, "registryHosts": ["registry.example.org"],
                             "approvedImagesURL": "https://api.github.com/repos/example/policy/contents/images.txt"}).encode()
        self.policy.side_effect = [policy, policy, b""]
        gateway = MagicMock()
        gateway.__enter__.return_value = gateway
        gateway.poll.return_value = None
        with patch.object(service.subprocess, "Popen", return_value=gateway) as start:
            with self.assertRaisesRegex(ValueError, "changed or was withdrawn"):
                service.serve(self.env, 20)
        self.assertEqual(self.prepare.call_args.args[2], [])
        self.assertEqual(start.call_args.args[0][-2:], ["--docker-cli", service.TOOLS / "docker"])
        self.assert_vm_stopped_with_data()

    def test_image_from_unlisted_registry_never_prepares_vm(self):
        self.policy.return_value = service_policy(hosts=("registry.example.org",))
        with self.assertRaisesRegex(ValueError, "approved image registry is not in the forced allowlist"):
            service.serve(self.env, 20)
        self.prepare.assert_not_called()
        self.assertFalse(self.front.exists())
        self.assert_vm_stopped_with_data()

    def test_unexpected_frontend_file_is_preserved(self):
        self.front.write_text("unexpected\n")
        with self.assertRaisesRegex(ValueError, "unexpected endpoint file"):
            service.serve(self.env, 20)
        self.prepare.assert_not_called()
        self.stop.assert_not_called()
        self.assertEqual(self.front.read_text(), "unexpected\n")
