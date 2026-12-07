"""Tests for service/aspis-service.py workspace validation, VM lifecycle, and audit logging."""

import importlib.util
import json
import plistlib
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

    def test_vm_freshness_checks_age_workspace_toolchain_and_disk(self):
        now = datetime(2026, 6, 15, 12, 0, tzinfo=timezone.utc)
        policy = {"maxVMAgeDays": 30}
        base_state = {
            "toolchainFingerprint": "abcd1234",
            "workspaceRoot": "/Users/alice/workspace",
            "createdAt": (now - timedelta(days=5)).isoformat().replace("+00:00", "Z"),
        }

        stale, reason = aspis_service.evaluate_vm_freshness(
            base_state, policy, "/Users/alice/workspace", "abcd1234", now=now
        )
        self.assertFalse(stale)
        self.assertEqual(reason, "fresh")

        # Exceeded age (30-day rebuild threshold).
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

        # Disk shrink triggers clean VM recreation instead of failing colima start.
        state_with_disk = dict(base_state, vmDiskGiB=80)
        shrink_policy = dict(policy, vmDiskGiB=60)
        stale, reason = aspis_service.evaluate_vm_freshness(
            state_with_disk, shrink_policy, "/Users/alice/workspace", "abcd1234", now=now
        )
        self.assertTrue(stale)
        self.assertEqual(reason, "vm_disk_shrink_recreate")

        # Disk growth does not require recreation.
        grow_policy = dict(policy, vmDiskGiB=100)
        stale, reason = aspis_service.evaluate_vm_freshness(
            state_with_disk, grow_policy, "/Users/alice/workspace", "abcd1234", now=now
        )
        self.assertFalse(stale)
        self.assertEqual(reason, "fresh")

    def test_purge_lima_image_cache_clears_colima_and_lima_caches(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            colima_cache = state / "cache" / "lima-download"
            colima_cache.mkdir(parents=True)
            (colima_cache / "ubuntu.qcow2").write_bytes(b"stale-image")

            lima_cache = state / "home" / "Library" / "Caches" / "lima" / "download"
            lima_cache.mkdir(parents=True)
            (lima_cache / "base.img").write_bytes(b"stale-lima-image")

            aspis_service.purge_lima_image_cache(state)

            self.assertTrue((state / "cache").is_dir())
            self.assertEqual(list((state / "cache").iterdir()), [])
            self.assertEqual(list((state / "home" / "Library" / "Caches" / "lima").iterdir()), [])

    def test_toolchain_fingerprint_changes_when_manifest_updates(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            colima = root / "colima"
            lima = root / "limactl"
            authz = root / "aspis-authz-linux-arm64"
            manifest = root / "toolchain-manifest.json"
            for f in (colima, lima, authz):
                f.write_bytes(b"binary")
            manifest.write_text('{"sysbox":{"version":"0.7.2"}}\n', encoding="utf-8")
            fp1 = aspis_service.toolchain_fingerprint(colima, lima, authz, manifest)
            manifest.write_text('{"sysbox":{"version":"0.7.3"}}\n', encoding="utf-8")
            fp2 = aspis_service.toolchain_fingerprint(colima, lima, authz, manifest)
            self.assertNotEqual(fp1, fp2)

    def test_effective_vm_resources_clamps_to_host_limits(self):
        # Small 8-core / 16 GiB Mac requesting 8 CPUs and 16 GiB RAM gets clamped safely.
        cpus, mem, disk = aspis_service.effective_vm_resources(
            {"vmCpus": 8, "vmMemoryGiB": 16, "vmDiskGiB": 80},
            host_cpus=8,
            host_memory_gib=16,
        )
        self.assertEqual((cpus, mem, disk), (6, 9, 80))

        # Large 14-core / 48 GiB Mac gets full requested allocation.
        cpus, mem, disk = aspis_service.effective_vm_resources(
            {"vmCpus": 8, "vmMemoryGiB": 16, "vmDiskGiB": 100},
            host_cpus=14,
            host_memory_gib=48,
        )
        self.assertEqual((cpus, mem, disk), (8, 16, 100))

    def test_audit_logger_writes_valid_jsonl(self):
        with tempfile.TemporaryDirectory() as tmp:
            log_file = Path(tmp) / "aspis-audit.jsonl"
            audit = aspis_service.AuditLogger(log_path=log_file, mirror_syslog=False)
            audit.emit("service_ready", "info", reason="ready", max_vm_age_days=30)
            lines = log_file.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 1)
            entry = json.loads(lines[0])
            self.assertEqual(entry["component"], "supervisor")
            self.assertEqual(entry["event"], "service_ready")
            self.assertEqual(entry["decision"], "info")
            self.assertEqual(entry["max_vm_age_days"], 30)

    def test_write_health_status_emits_plist_and_json_for_osquery(self):
        with tempfile.TemporaryDirectory() as tmp:
            now = datetime(2026, 6, 15, 12, 0, tzinfo=timezone.utc)
            policy = {"maxVMAgeDays": 30}
            vm_state = {
                "toolchainFingerprint": "abcd1234",
                "createdAt": (now - timedelta(days=7)).isoformat().replace("+00:00", "Z"),
                "vmCpus": 6,
                "vmMemoryGiB": 12,
                "vmDiskGiB": 60,
                "colimaVersion": "colima version v0.10.3",
                "limaVersion": "limactl version 2.2.1",
                "dockerVersion": "29.10.1",
                "sysboxVersion": "0.7.2.linux",
            }
            aspis_service.write_health_status(
                "healthy",
                reason="ready",
                policy=policy,
                policy_bytes=b'{"version":1}',
                vm_state=vm_state,
                vm_stale=False,
                status_dir=tmp,
                now=now,
            )
            json_data = json.loads((Path(tmp) / "status.json").read_text(encoding="utf-8"))
            plist_data = plistlib.loads((Path(tmp) / "status.plist").read_bytes())
            self.assertEqual(json_data, plist_data)
            self.assertEqual(plist_data["status"], "healthy")
            self.assertEqual(plist_data["vmAgeDays"], 7)
            self.assertEqual(plist_data["vmCpus"], 6)
            self.assertEqual(plist_data["vmMemoryGiB"], 12)
            self.assertFalse(plist_data["vmStale"])
            self.assertEqual(plist_data["updatedAtEpoch"], int(now.timestamp()))


if __name__ == "__main__":
    unittest.main()
