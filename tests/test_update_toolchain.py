"""Offline unit tests for scripts/update-toolchain.py."""

import importlib.util
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
UPDATER_PATH = REPO / "scripts" / "update-toolchain.py"

spec = importlib.util.spec_from_file_location("update_toolchain", UPDATER_PATH)
updater = importlib.util.module_from_spec(spec)
spec.loader.exec_module(updater)


class UpdateToolchainTests(unittest.TestCase):
    def test_parse_latest_docker_cli_picks_highest_stable_semver(self):
        html = """
        <a href="docker-cli_28.5.1.tgz">docker-cli_28.5.1.tgz</a>
        <a href="docker-cli_29.10.1.tgz">docker-cli_29.10.1.tgz</a>
        <a href="docker-cli_29.9.4.tgz">docker-cli_29.9.4.tgz</a>
        <a href="docker-cli_30.0.0-rc.1.tgz">docker-cli_30.0.0-rc.1.tgz</a>
        """
        ver, filename = updater.parse_latest_docker_cli(html)
        self.assertEqual(ver, "29.10.1")
        self.assertEqual(filename, "docker-cli_29.10.1.tgz")

    def test_parse_sha256sums(self):
        digest = "a" * 64
        text = f"{digest}  *colima-Darwin-arm64\n{'b'*64}  colima-Darwin-amd64\n"
        self.assertEqual(updater.parse_sha256sums(text, "colima-Darwin-arm64"), digest)
        self.assertIsNone(updater.parse_sha256sums(text, "missing-file"))

    def test_rejects_non_https_urls(self):
        with self.assertRaises(ValueError):
            updater.http_get_bytes("http://example.com/file")
        with self.assertRaises(ValueError):
            updater.sha256_url("http://example.com/file")


if __name__ == "__main__":
    unittest.main()
