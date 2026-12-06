import io
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

from test_gateway_access import IMAGE, gateway


URL = "https://api.github.com/repos/example/approvals/contents/approved-images.txt?ref=main"
IMAGE_ID = "sha256:" + "1" * 64


def response(status, body="", etag=None):
    stream = io.BytesIO(body.encode())
    stream.status = status
    stream.getheader = lambda key, default: etag if key == "ETag" and etag is not None else default
    return stream


class GitHubApprovalsTest(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(TemporaryDirectory(dir="/tmp")))
        self.approvals = gateway.GitHubApprovals(URL, self.directory / "token")
        self.connect = self.enterContext(patch.object(gateway.http.client, "HTTPSConnection"))
        self.client = self.connect.return_value
        self.clock = self.enterContext(patch.object(gateway.time, "monotonic", return_value=100))

    def test_conditional_refresh_revokes_a_digest_without_changing_the_profile(self):
        self.client.getresponse.side_effect = [response(200, f"# fixture\n{IMAGE}\n", '"one"'),
                                               response(304), response(200, "# all approvals withdrawn\n", '"two"')]
        self.approvals.require(IMAGE)
        self.clock.return_value += 30
        self.approvals.require(IMAGE)
        self.assertEqual(self.client.request.call_count, 1)
        self.clock.return_value += 30
        self.approvals.require(IMAGE)
        self.assertEqual(self.client.request.call_args.kwargs["headers"]["If-None-Match"], '"one"')
        self.clock.return_value += 60
        with self.assertRaisesRegex(gateway.Denied, "not in the GitHub approval list"):
            self.approvals.require(IMAGE)
        self.assertEqual(self.client.request.call_args.args[1], "/repos/example/approvals/contents/approved-images.txt?ref=main")

    def test_invalid_update_fails_closed_and_does_not_use_last_known_approvals(self):
        self.client.getresponse.side_effect = [response(200, IMAGE, '"one"'), response(200, f"{IMAGE}\nalpine:latest\n")]
        self.approvals.require(IMAGE)
        self.clock.return_value += 60
        with self.assertRaisesRegex(gateway.Denied, "GitHub image approvals are unavailable"):
            self.approvals.require(IMAGE)
        with self.assertRaisesRegex(gateway.Denied, "GitHub image approvals are unavailable"):
            self.approvals.require(IMAGE)
        self.assertEqual(self.client.request.call_count, 2)

    def test_private_repository_token_is_only_sent_to_the_fixed_api(self):
        self.approvals.token_path.write_text("github_pat_fixture\n")
        self.approvals.token_path.chmod(0o600)
        self.client.getresponse.return_value = response(302)
        with self.assertRaisesRegex(gateway.Denied, "GitHub image approvals are unavailable"):
            self.approvals.require(IMAGE)
        self.connect.assert_called_once()
        self.assertEqual(self.connect.call_args.args[0], "api.github.com")
        self.assertEqual(self.client.request.call_args.kwargs["headers"]["Authorization"], "Bearer github_pat_fixture")

    def test_cached_image_requires_approval_but_does_not_need_the_registry(self):
        approvals = Mock()
        images = gateway.RepositoryImages("/unused", "/unused", [], approvals=approvals,
                                          registry_hosts=["registry-1.docker.io"])
        with patch.object(gateway, "local_image_id", return_value=IMAGE_ID) as inspect, \
             patch.object(gateway.subprocess, "run") as pull:
            self.assertIn(IMAGE, images)
            self.assertNotIn("registry.example.org/library/alpine" + IMAGE[IMAGE.index("@"):], images)
            self.assertEqual(images.resolve(IMAGE), IMAGE_ID)
            approvals.require.side_effect = gateway.Denied("withdrawn", "image_not_approved")
            with self.assertRaisesRegex(gateway.Denied, "withdrawn"):
                images.resolve(IMAGE)
            inspect.assert_called_once_with("/unused", IMAGE)
            pull.assert_not_called()

    def test_cold_image_is_checked_again_after_pull(self):
        approvals = Mock()
        approvals.require.side_effect = [None, gateway.Denied("withdrawn", "image_not_approved")]
        images = gateway.RepositoryImages("/unused", "/unused", [], approvals=approvals)
        with patch.object(gateway, "local_image_id", side_effect=[gateway.MissingImage(), IMAGE_ID]), \
             patch.object(gateway.subprocess, "run") as pull:
            with self.assertRaisesRegex(gateway.Denied, "withdrawn"):
                images.resolve(IMAGE)
            pull.assert_called_once()
            self.assertEqual(pull.call_args.args[0][-1], IMAGE)
