"""Tests for service/aspis-service.py workspace validation, VM lifecycle, and audit logging."""

import importlib.util
import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SERVICE_PATH = REPO / "service" / "aspis-service.py"

spec = importlib.util.spec_from_file_location("aspis_service", SERVICE_PATH)
aspis_service = importlib.util.module_from_spec(spec)
spec.loader.exec_module(aspis_service)


class ManagedServiceTests(unittest.TestCase):
    def test_validate_workspace_root_allows_scoped_workspace(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "alice" / "workspace"
            ws.mkdir(parents=True)
            resolved = aspis_service.validate_workspace_root(str(ws), "workspace")
            self.assertEqual(resolved, str(ws.resolve()))

    def test_validate_workspace_root_rejects_home_and_symlinks(self):
        with tempfile.TemporaryDirectory() as tmp:
            real_ws = Path(tmp) / "real" / "workspace"
            real_ws.mkdir(parents=True)
            link_ws = Path(tmp) / "workspace"
            link_ws.symlink_to(real_ws)

            with self.assertRaises(ValueError):
                aspis_service.validate_workspace_root(str(link_ws), "workspace")

            with self.assertRaises(ValueError):
                aspis_service.validate_workspace_root("/", "workspace")

            hidden = Path(tmp) / ".ssh" / "workspace"
            hidden.mkdir(parents=True)
            with self.assertRaises(ValueError):
                aspis_service.validate_workspace_root(str(hidden), "workspace")

            wrong_suffix = Path(tmp) / "alice" / "projects"
            wrong_suffix.mkdir(parents=True)
            with self.assertRaises(ValueError):
                aspis_service.validate_workspace_root(str(wrong_suffix), "workspace")

    def test_vm_freshness_checks_generation_age_workspace_and_toolchain(self):
        now = datetime(2026, 6, 15, 12, 0, tzinfo=timezone.utc)
        policy = {"minVMGeneration": 2, "maxVMAgeDays": 30}
        base_state = {
            "vmGeneration": 2,
            "toolchainFingerprint": "abcd1234",
            "workspaceRoot": "/Users/alice/workspace",
            "createdAt": (now - timedelta(days=5)).isoformat().replace("+00:00", "Z"),
        }

        stale, reason = aspis_service.evaluate_vm_freshness(
            base_state, policy, "/Users/alice/workspace", "abcd1234", now=now
        )
        self.assertFalse(stale)
        self.assertEqual(reason, "fresh")

        # Outdated generation (e.g. CVE advisory bump).
        old_gen = dict(base_state, vmGeneration=1)
        stale, reason = aspis_service.evaluate_vm_freshness(
            old_gen, policy, "/Users/alice/workspace", "abcd1234", now=now
        )
        self.assertTrue(stale)
        self.assertEqual(reason, "vm_generation_outdated")

        # Exceeded age (monthly rotation).
        old_age = dict(base_state, createdAt=(now - timedelta(days=31)).isoformat().replace("+00:00", "Z"))
        stale, reason = aspis_service.evaluate_vm_freshness(
            old_age, policy, "/Users/alice/workspace", "abcd1234", now=now
        )
        self.assertTrue(stale)
        self.assertEqual(reason, "vm_age_exceeded")

        # Toolchain updated.
        stale, reason = aspis_service.evaluate_vm_freshness(
            base_state, policy, "/Users/alice/workspace", "ffff9999", now=now
        )
        self.assertTrue(stale)
        self.assertEqual(reason, "toolchain_updated")

        # Workspace changed.
        stale, reason = aspis_service.evaluate_vm_freshness(
            base_state, policy, "/Users/bob/workspace", "abcd1234", now=now
        )
        self.assertTrue(stale)
        self.assertEqual(reason, "workspace_changed")

    def test_audit_logger_writes_valid_jsonl(self):
        with tempfile.TemporaryDirectory() as tmp:
            log_file = Path(tmp) / "aspis-audit.jsonl"
            audit = aspis_service.AuditLogger(log_path=log_file, mirror_syslog=False)
            audit.emit("service_ready", "info", reason="ready", vm_generation=2)
            lines = log_file.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 1)
            entry = json.loads(lines[0])
            self.assertEqual(entry["component"], "supervisor")
            self.assertEqual(entry["event"], "service_ready")
            self.assertEqual(entry["decision"], "info")
            self.assertEqual(entry["vm_generation"], 2)


if __name__ == "__main__":
    unittest.main()
