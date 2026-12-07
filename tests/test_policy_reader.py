"""Tests for policy-reader.swift profile validation."""

import json
import plistlib
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
READER_SRC = REPO / "policy-reader.swift"
SAMPLE_PROFILE = REPO / "jamf" / "aspis-policy.mobileconfig"


def build_profile(policy_dict, scope="System"):
    return {
        "PayloadType": "Configuration",
        "PayloadVersion": 1,
        "PayloadIdentifier": "org.example.colima.aspis.test",
        "PayloadUUID": "11111111-1111-1111-1111-111111111111",
        "PayloadScope": scope,
        "PayloadContent": [
            {
                "PayloadType": "com.apple.ManagedClient.preferences",
                "PayloadVersion": 1,
                "PayloadIdentifier": "org.example.colima.aspis.test.prefs",
                "PayloadUUID": "22222222-2222-2222-2222-222222222222",
                "PayloadContent": {
                    "org.example.colima.aspis": {
                        "Forced": [
                            {
                                "mcx_preference_settings": {
                                    "AspisPolicy": policy_dict,
                                }
                            }
                        ]
                    }
                },
            }
        ],
    }


class PolicyReaderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmpdir = tempfile.TemporaryDirectory()
        cls.reader_bin = Path(cls._tmpdir.name) / "aspis-policy-reader"
        subprocess.run(
            ["/usr/bin/swiftc", "-O", str(READER_SRC), "-o", str(cls.reader_bin)],
            check=True,
        )

    @classmethod
    def tearDownClass(cls):
        cls._tmpdir.cleanup()

    def run_validate(self, profile_path):
        return subprocess.run(
            [str(self.reader_bin), "--validate-profile", str(profile_path)],
            capture_output=True,
            text=True,
            timeout=10,
        )

    def write_profile(self, policy_dict, scope="System"):
        path = Path(self._tmpdir.name) / f"profile-{id(policy_dict)}.mobileconfig"
        with path.open("wb") as fh:
            plistlib.dump(build_profile(policy_dict, scope=scope), fh)
        return path

    def test_sample_profile_is_valid(self):
        res = self.run_validate(SAMPLE_PROFILE)
        self.assertEqual(res.returncode, 0, res.stderr)
        parsed = json.loads(res.stdout)
        self.assertEqual(parsed["version"], 1)
        self.assertEqual(parsed["allowedPushRegistries"], [])
        self.assertEqual(parsed["workspaceSubpath"], "workspace")
        self.assertEqual(parsed["maxVMAgeDays"], 30)
        self.assertEqual(parsed["vmCpus"], 4)
        self.assertEqual(parsed["vmMemoryGiB"], 8)
        self.assertEqual(parsed["vmDiskGiB"], 60)
        self.assertFalse(parsed["allowImageLoad"])
        self.assertFalse(parsed["allowLegacyBuild"])
        self.assertFalse(parsed["allowBuildSecrets"])

    def test_defaults_max_vm_age_days_to_30_when_omitted(self):
        profile = self.write_profile(
            {
                "Version": 1,
                "AllowedPullRegistries": ["123456789012.dkr.ecr.eu-west-1.amazonaws.com"],
                "DaemonProxyHosts": ["123456789012.dkr.ecr.eu-west-1.amazonaws.com"],
            }
        )
        res = self.run_validate(profile)
        self.assertEqual(res.returncode, 0, res.stderr)
        parsed = json.loads(res.stdout)
        self.assertEqual(parsed["maxVMAgeDays"], 30)

    def test_rejects_out_of_bounds_vm_sizing_and_age(self):
        for bad_field, bad_val in [
            ("MaxVMAgeDays", 0),
            ("MaxVMAgeDays", 400),
            ("VMCpus", 1),
            ("VMCpus", 32),
            ("VMMemoryGiB", 1),
            ("VMMemoryGiB", 128),
            ("VMDiskGiB", 10),
        ]:
            profile = self.write_profile(
                {
                    "Version": 1,
                    "AllowedPullRegistries": ["123456789012.dkr.ecr.eu-west-1.amazonaws.com"],
                    "DaemonProxyHosts": ["123456789012.dkr.ecr.eu-west-1.amazonaws.com"],
                    bad_field: bad_val,
                }
            )
            res = self.run_validate(profile)
            self.assertNotEqual(res.returncode, 0, f"expected {bad_field}={bad_val} to fail")

    def test_rejects_missing_daemon_proxy_hosts(self):
        profile = self.write_profile(
            {
                "Version": 1,
                "AllowedPullRegistries": ["123456789012.dkr.ecr.eu-west-1.amazonaws.com"],
            }
        )
        res = self.run_validate(profile)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("DaemonProxyHosts", res.stderr)

    def test_rejects_non_bool_build_flags(self):
        profile = self.write_profile(
            {
                "Version": 1,
                "AllowedPullRegistries": ["123456789012.dkr.ecr.eu-west-1.amazonaws.com"],
                "DaemonProxyHosts": ["123456789012.dkr.ecr.eu-west-1.amazonaws.com"],
                "AllowLegacyBuild": "yes",
            }
        )
        res = self.run_validate(profile)
        self.assertNotEqual(res.returncode, 0)

    def test_rejects_public_docker_hub_push(self):
        profile = self.write_profile(
            {
                "Version": 1,
                "AllowedPullRegistries": ["123456789012.dkr.ecr.eu-west-1.amazonaws.com"],
                "AllowedPushRegistries": ["docker.io/myteam"],
                "DaemonProxyHosts": ["123456789012.dkr.ecr.eu-west-1.amazonaws.com"],
            }
        )
        res = self.run_validate(profile)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("Docker Hub", res.stderr)

    def test_rejects_hidden_workspace_subpath(self):
        profile = self.write_profile(
            {
                "Version": 1,
                "AllowedPullRegistries": ["123456789012.dkr.ecr.eu-west-1.amazonaws.com"],
                "DaemonProxyHosts": ["123456789012.dkr.ecr.eu-west-1.amazonaws.com"],
                "WorkspaceSubpath": ".ssh",
            }
        )
        res = self.run_validate(profile)
        self.assertNotEqual(res.returncode, 0)

    def test_rejects_user_scoped_profile(self):
        profile = self.write_profile(
            {
                "Version": 1,
                "AllowedPullRegistries": ["123456789012.dkr.ecr.eu-west-1.amazonaws.com"],
                "DaemonProxyHosts": ["123456789012.dkr.ecr.eu-west-1.amazonaws.com"],
            },
            scope="User",
        )
        res = self.run_validate(profile)
        self.assertNotEqual(res.returncode, 0)

    def test_rejects_proxy_hosts_missing_pull_registry(self):
        profile = self.write_profile(
            {
                "Version": 1,
                "AllowedPullRegistries": ["123456789012.dkr.ecr.eu-west-1.amazonaws.com"],
                "DaemonProxyHosts": ["other.example.com"],
            }
        )
        res = self.run_validate(profile)
        self.assertNotEqual(res.returncode, 0)

    def test_rejects_unknown_keys(self):
        profile = self.write_profile(
            {
                "Version": 1,
                "AllowedPullRegistries": ["123456789012.dkr.ecr.eu-west-1.amazonaws.com"],
                "DaemonProxyHosts": ["123456789012.dkr.ecr.eu-west-1.amazonaws.com"],
                "UnexpectedKey": True,
            }
        )
        res = self.run_validate(profile)
        self.assertNotEqual(res.returncode, 0)


if __name__ == "__main__":
    unittest.main()
