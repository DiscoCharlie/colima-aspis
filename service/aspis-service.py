#!/usr/bin/env python3
"""Supervise the Jamf-managed Aspis Colima VM, lifecycle rotation, and audit stream."""

import fcntl
import grp
import hashlib
import json
import os
import plistlib
import pwd
import shutil
import signal
import stat
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path


INSTALL = Path("/Library/Application Support/Aspis")
STATE = Path("/private/var/db/aspis")
FRONT = Path("/private/var/db/aspis-gateway")
STATUS_DIR = Path("/private/var/db/aspis-status")
SOCKET = FRONT / "docker.sock"
AUDIT_LOG = Path("/private/var/log/aspis-audit.jsonl")
TOOLS = INSTALL / "toolchain/bin"
COLIMA = TOOLS / "colima"
LIMACTL = TOOLS / "limactl"
READER = INSTALL / "bin/aspis-policy-reader"
AUTHZ_BIN = INSTALL / "bin/aspis-authz-linux-arm64"
PROFILE = "aspis"

STOP = threading.Event()
FORBIDDEN_WORKSPACE_ROOTS = {
    "/",
    "/Users",
    "/Users/Shared",
    "/etc",
    "/private",
    "/private/etc",
    "/private/var",
    "/var",
    "/Library",
    "/System",
    "/Applications",
}
FORBIDDEN_PATH_SEGMENTS = {
    ".",
    "..",
    ".aws",
    ".docker",
    ".git-credentials",
    ".gnupg",
    ".kube",
    ".ssh",
}


class AuditLogger:
    """Thread-safe JSONL audit logger with optional macOS Unified Logging mirror for alerts."""

    def __init__(self, log_path=AUDIT_LOG, mirror_syslog=True):
        self.log_path = Path(log_path) if log_path else None
        self.mirror_syslog = mirror_syslog
        self._lock = threading.Lock()

    def write_raw_line(self, line):
        text = line.strip()
        if not text:
            return
        with self._lock:
            self._append(text)
            try:
                parsed = json.loads(text)
            except json.JSONDecodeError:
                parsed = None
            if self.mirror_syslog and isinstance(parsed, dict):
                if parsed.get("decision") in {"deny", "error"}:
                    self._mirror_unified_log(text)

    def emit(self, event, decision, reason="", component="supervisor", **extra):
        record = {
            "ts": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "component": component,
            "event": event,
            "decision": decision,
        }
        if reason:
            record["reason"] = reason
        for k, v in extra.items():
            if v is not None and v != "":
                record[k] = v
        line = json.dumps(record, separators=(",", ":"), sort_keys=True)
        self.write_raw_line(line)

    def _append(self, line):
        if self.log_path is not None:
            try:
                self.log_path.parent.mkdir(parents=True, exist_ok=True)
                with self.log_path.open("a", encoding="utf-8") as fh:
                    fh.write(line + "\n")
                    return
            except OSError:
                pass
        sys.stdout.write(line + "\n")
        sys.stdout.flush()

    @staticmethod
    def _mirror_unified_log(line):
        logger_bin = Path("/usr/bin/logger")
        if not logger_bin.is_file():
            return
        try:
            subprocess.run(
                [str(logger_bin), "-t", "aspis-audit", "-p", "daemon.notice", line],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=2,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            pass


def protected_path(path, owner, kind):
    info = path.lstat()
    if info.st_uid != owner or info.st_mode & 0o022 or not kind(info.st_mode):
        raise ValueError(f"unexpected owner, mode or type for {path}")
    return info


def trusted_installed_file(path):
    target = path.resolve(strict=True)
    if not target.is_relative_to(INSTALL):
        raise ValueError(f"installed file resolves outside Aspis: {path}")
    for parent in dict.fromkeys((*path.parents, *target.parents)):
        protected_path(parent, 0, stat.S_ISDIR)
    if path.lstat().st_uid != 0:
        raise ValueError(f"installed entry is not root-owned: {path}")
    protected_path(target, 0, stat.S_ISREG)


def validate_workspace_root(candidate_path, workspace_subpath):
    """Ensure the mounted workspace path is strictly scoped (never $HOME or system paths)."""
    raw = str(candidate_path).strip()
    if not raw or not raw.startswith("/"):
        raise ValueError("workspace root must be an absolute path")
    path_obj = Path(raw)
    if path_obj.is_symlink():
        raise ValueError("workspace root must not be a symlink")
    if not path_obj.is_dir():
        raise ValueError(f"workspace root does not exist or is not a directory: {raw}")

    resolved = path_obj.resolve(strict=True)
    resolved_str = str(resolved)
    if resolved_str in FORBIDDEN_WORKSPACE_ROOTS:
        raise ValueError(f"refusing to mount forbidden directory: {resolved_str}")

    # Never mount /Users/<user> ($HOME) directly.
    parts = resolved.parts
    if len(parts) == 3 and parts[0] == "/" and parts[1] == "Users":
        raise ValueError("refusing to mount user home directory ($HOME)")

    for segment in parts[1:]:
        if segment.lower() in FORBIDDEN_PATH_SEGMENTS or segment.startswith("."):
            raise ValueError(f"workspace root contains prohibited path segment: {segment}")

    expected_suffix = tuple(workspace_subpath.strip("/").split("/"))
    if not expected_suffix or parts[-len(expected_suffix) :] != expected_suffix:
        raise ValueError(f"workspace root {resolved_str} must end with policy WorkspaceSubpath '{workspace_subpath}'")

    return resolved_str


def resolve_workspace_root(state_dir, policy):
    """Read the configured workspace root file written during activation and validate it."""
    marker = Path(state_dir) / "workspace-root"
    if not marker.is_file() or marker.is_symlink():
        raise ValueError(f"workspace configuration missing at {marker}; run activation script")
    candidate = marker.read_text(encoding="utf-8").strip()
    return validate_workspace_root(candidate, policy["workspaceSubpath"])


def detect_host_resources():
    """Return (host_cpus, host_memory_gib) on macOS with safe fallbacks."""
    host_cpus = os.cpu_count() or 4
    host_mem_gib = 16
    try:
        out = subprocess.check_output(["/usr/sbin/sysctl", "-n", "hw.memsize"], text=True, timeout=3).strip()
        mem_bytes = int(out)
        if mem_bytes > 0:
            host_mem_gib = max(4, mem_bytes // (1024 ** 3))
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    return host_cpus, host_mem_gib


def effective_vm_resources(policy, host_cpus=None, host_memory_gib=None):
    """Clamp Jamf-requested VM resources to safe bounds for the physical Mac."""
    if host_cpus is None or host_memory_gib is None:
        detected_cpus, detected_mem = detect_host_resources()
        if host_cpus is None:
            host_cpus = detected_cpus
        if host_memory_gib is None:
            host_memory_gib = detected_mem

    req_cpus = int(policy.get("vmCpus", 4))
    req_mem = int(policy.get("vmMemoryGiB", 8))
    req_disk = int(policy.get("vmDiskGiB", 60))

    max_safe_cpus = max(2, min(16, int(host_cpus) - 2))
    max_safe_mem = max(2, min(64, int(int(host_memory_gib) * 0.6)))

    cpus = max(2, min(req_cpus, max_safe_cpus))
    memory_gib = max(2, min(req_mem, max_safe_mem))
    disk_gib = max(20, min(req_disk, 256))
    return cpus, memory_gib, disk_gib


def toolchain_fingerprint(
    colima_bin=COLIMA,
    limactl_bin=LIMACTL,
    authz_bin=AUTHZ_BIN,
    manifest_file=INSTALL / "toolchain/share/toolchain-manifest.json",
):
    """Compute a deterministic fingerprint of installed stock binaries, manifest, and AuthZ binary."""
    digest = hashlib.sha256()
    for item in (colima_bin, limactl_bin, authz_bin, manifest_file):
        p = Path(item)
        digest.update(p.name.encode("utf-8"))
        digest.update(b"\x00")
        if p.is_file():
            digest.update(hashlib.sha256(p.read_bytes()).digest())
    return digest.hexdigest()[:16]


def evaluate_vm_freshness(vm_state, policy, expected_workspace, expected_fingerprint, now=None):
    """Return (needs_recreate, reason) by checking age, workspace, toolchain, and disk."""
    if not isinstance(vm_state, dict):
        return True, "vm_state_missing"

    if vm_state.get("workspaceRoot") != expected_workspace:
        return True, "workspace_changed"

    if expected_fingerprint and vm_state.get("toolchainFingerprint") != expected_fingerprint:
        return True, "toolchain_updated"

    current_disk = vm_state.get("vmDiskGiB")
    requested_disk = policy.get("vmDiskGiB")
    if isinstance(current_disk, int) and isinstance(requested_disk, int) and requested_disk < current_disk:
        return True, "vm_disk_shrink_recreate"

    created_raw = vm_state.get("createdAt")
    if not isinstance(created_raw, str):
        return True, "vm_created_at_missing"
    try:
        created_at = datetime.fromisoformat(created_raw.replace("Z", "+00:00"))
    except ValueError:
        return True, "vm_created_at_invalid"

    current_time = now or datetime.now(timezone.utc)
    age_days = (current_time - created_at).total_seconds() / 86400.0
    max_age = policy.get("maxVMAgeDays", 30)
    if age_days >= max_age:
        return True, "vm_age_exceeded"

    return False, "fresh"


def write_health_status(
    status,
    reason="",
    policy=None,
    policy_bytes=None,
    vm_state=None,
    vm_stale=False,
    status_dir=STATUS_DIR,
    now=None,
):
    """Write atomic, world-readable status.plist and status.json for osquery inventory.

    Never writes credentials, tokens, or secret values.
    """
    current_time = now or datetime.now(timezone.utc)
    record = {
        "schemaVersion": 1,
        "status": str(status),
        "reason": str(reason),
        "updatedAt": current_time.isoformat().replace("+00:00", "Z"),
        "updatedAtEpoch": int(current_time.timestamp()),
        "servicePid": os.getpid(),
        "policySha256": hashlib.sha256(policy_bytes).hexdigest()[:16] if policy_bytes else "",
        "maxVMAgeDays": int(policy.get("maxVMAgeDays", 30)) if isinstance(policy, dict) else 30,
        "vmAgeDays": -1,
        "vmCreatedAt": "",
        "vmStale": bool(vm_stale),
        "vmCpus": 0,
        "vmMemoryGiB": 0,
        "vmDiskGiB": 0,
        "colimaVersion": "",
        "limaVersion": "",
        "dockerVersion": "",
        "sysboxVersion": "",
        "toolchainFingerprint": "",
    }
    if isinstance(vm_state, dict):
        record["vmCreatedAt"] = str(vm_state.get("createdAt", ""))
        record["vmCpus"] = int(vm_state.get("vmCpus", 0) or 0)
        record["vmMemoryGiB"] = int(vm_state.get("vmMemoryGiB", 0) or 0)
        record["vmDiskGiB"] = int(vm_state.get("vmDiskGiB", 0) or 0)
        record["colimaVersion"] = str(vm_state.get("colimaVersion", ""))
        record["limaVersion"] = str(vm_state.get("limaVersion", ""))
        record["dockerVersion"] = str(vm_state.get("dockerVersion", ""))
        record["sysboxVersion"] = str(vm_state.get("sysboxVersion", ""))
        record["toolchainFingerprint"] = str(vm_state.get("toolchainFingerprint", ""))
        created_raw = record["vmCreatedAt"]
        if created_raw:
            try:
                created_at = datetime.fromisoformat(created_raw.replace("Z", "+00:00"))
                record["vmAgeDays"] = max(0, int((current_time - created_at).total_seconds() // 86400))
            except ValueError:
                pass

    target_dir = Path(status_dir)
    try:
        target_dir.mkdir(mode=0o755, parents=True, exist_ok=True)
        json_tmp = target_dir / "status.json.tmp"
        json_tmp.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        os.chmod(json_tmp, 0o644)
        json_tmp.replace(target_dir / "status.json")

        plist_tmp = target_dir / "status.plist.tmp"
        plist_tmp.write_bytes(plistlib.dumps(record, fmt=plistlib.FMT_XML, sort_keys=True))
        os.chmod(plist_tmp, 0o644)
        plist_tmp.replace(target_dir / "status.plist")
    except OSError:
        pass
    return record


def load_vm_state(state_dir):
    state_file = Path(state_dir) / "vm-state.json"
    if not state_file.is_file():
        return None
    try:
        return json.loads(state_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def environment():
    identity = pwd.getpwnam("_aspis")
    group = grp.getgrnam("aspis-docker")
    uid = os.getuid()
    if uid == 0 or uid != identity.pw_uid or os.geteuid() != uid:
        raise ValueError("run the service as the dedicated _aspis account")
    if group.gr_gid not in {os.getgid(), *os.getgroups()}:
        raise ValueError("_aspis must belong to the aspis-docker group")
    if stat.S_IMODE(protected_path(STATE, uid, stat.S_ISDIR).st_mode) != 0o700:
        raise ValueError("Aspis state must be private to _aspis")
    front = protected_path(FRONT, uid, stat.S_ISDIR)
    if front.st_gid != group.gr_gid or stat.S_IMODE(front.st_mode) != 0o750:
        raise ValueError("the endpoint directory must be _aspis:aspis-docker with mode 0750")

    for path in (
        COLIMA,
        LIMACTL,
        TOOLS / "docker",
        TOOLS / "python3",
        READER,
        AUTHZ_BIN,
        INSTALL / "service/aspis-service.py",
        INSTALL / "service/socket-relay.py",
        INSTALL / "service/prepare-vm.sh",
        INSTALL / "colima.yaml",
    ):
        trusted_installed_file(path)

    env = {"PATH": f"{TOOLS}:/usr/bin:/bin:/usr/sbin:/sbin", "LANG": "en_US.UTF-8"}
    for key, dirname in {
        "HOME": "home",
        "COLIMA_HOME": "c",
        "COLIMA_CACHE_HOME": "cache",
        "DOCKER_CONFIG": "docker",
        "TMPDIR": "tmp",
    }.items():
        directory = STATE / dirname
        directory.mkdir(mode=0o700, exist_ok=True)
        if stat.S_IMODE(protected_path(directory, uid, stat.S_ISDIR).st_mode) != 0o700:
            raise ValueError(f"{directory} must be private to _aspis")
        env[key] = str(directory)
    return env, group.gr_gid


def read_policy(env):
    try:
        result = subprocess.run([str(READER), "--read"], env=env, capture_output=True, timeout=5)
    except (OSError, subprocess.TimeoutExpired):
        return b""
    return result.stdout if result.returncode == 0 else b""


def remove_listener():
    try:
        info = SOCKET.lstat()
    except FileNotFoundError:
        return
    if not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.getuid():
        raise ValueError("refusing to remove an unexpected endpoint file")
    SOCKET.unlink()


def listener_ready(gid):
    try:
        info = SOCKET.lstat()
    except FileNotFoundError:
        return False
    return (
        stat.S_ISSOCK(info.st_mode)
        and info.st_uid == os.getuid()
        and info.st_gid == gid
        and stat.S_IMODE(info.st_mode) == 0o660
    )


def terminate(proc, process_group=False):
    if proc is None or proc.poll() is not None:
        return
    send = (lambda sig: os.killpg(proc.pid, sig)) if process_group else proc.send_signal
    try:
        send(signal.SIGTERM)
        proc.wait(timeout=8)
    except subprocess.TimeoutExpired:
        send(signal.SIGKILL)
        proc.wait()
    except ProcessLookupError:
        proc.wait()


def stream_process_lines(proc, audit):
    if proc.stdout is None:
        return
    for line in proc.stdout:
        audit.write_raw_line(line)


def start_journal_stream(env, audit):
    """Start streaming guest aspis-authz JSONL decisions into the host audit log."""
    proc = subprocess.Popen(
        [
            str(COLIMA),
            "ssh",
            "--profile",
            PROFILE,
            "--",
            "journalctl",
            "-u",
            "aspis-authz",
            "-f",
            "-n",
            "0",
            "-o",
            "cat",
            "--no-pager",
        ],
        env=env,
        cwd=STATE,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
    )
    threading.Thread(target=stream_process_lines, args=(proc, audit), daemon=True).start()
    return proc


def purge_lima_image_cache(state_dir=STATE):
    """Clear Colima and Lima base-image caches so VM rebuilds download a fresh guest OS image."""
    state = Path(state_dir)
    for cache_dir in (state / "cache", state / "home" / "Library" / "Caches" / "lima"):
        if cache_dir.is_symlink():
            cache_dir.unlink()
            continue
        if cache_dir.is_dir():
            for child in cache_dir.iterdir():
                if child.is_symlink() or child.is_file():
                    child.unlink()
                elif child.is_dir():
                    shutil.rmtree(child, ignore_errors=True)
    cache_root = state / "cache"
    cache_root.mkdir(mode=0o700, exist_ok=True)
    os.chmod(cache_root, 0o700)


def delete_stale_vm(env, audit, reason):
    audit.emit("vm_recreate", "info", reason=reason)
    subprocess.run(
        [str(COLIMA), "delete", PROFILE, "--data", "--force"],
        env=env,
        cwd=STATE,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=90,
        check=False,
    )
    purge_lima_image_cache(STATE)
    for marker in (STATE / "vm-state.json", STATE / "force-recreate"):
        try:
            marker.unlink()
        except FileNotFoundError:
            pass


def prepare_vm(env, policy_file, workspace_root, fp, expected_policy_bytes, vm_cpus, vm_memory_gib, vm_disk_gib):
    deadline = time.monotonic() + 600
    prep_env = dict(env)
    prep_env["ASPIS_VM_CPUS"] = str(vm_cpus)
    prep_env["ASPIS_VM_MEMORY_GIB"] = str(vm_memory_gib)
    prep_env["ASPIS_VM_DISK_GIB"] = str(vm_disk_gib)
    cmd = [
        "/bin/sh",
        str(INSTALL / "service/prepare-vm.sh"),
        str(policy_file),
        workspace_root,
        fp,
        str(STATE / "vm-state.json"),
    ]
    with subprocess.Popen(cmd, env=prep_env, cwd=STATE, stdin=subprocess.DEVNULL, start_new_session=True) as setup:
        try:
            while setup.poll() is None:
                if STOP.wait(3) or read_policy(env) != expected_policy_bytes:
                    raise ValueError("startup interrupted or forced policy changed")
                if time.monotonic() >= deadline:
                    raise ValueError("Colima VM preparation timed out")
            if setup.returncode:
                raise ValueError(f"Colima VM preparation failed ({setup.returncode})")
        finally:
            terminate(setup, process_group=True)


def serve(env, gid, audit):
    raw_sock = Path(env["COLIMA_HOME"]) / PROFILE / "docker.sock"
    remove_listener()
    journal_proc = None
    policy = None
    expected = b""
    try:
        write_health_status("starting", reason="initializing", vm_state=load_vm_state(STATE))
        expected = read_policy(env)
        if not expected or STOP.is_set():
            write_health_status("policy_unavailable", reason="forced_policy_missing", vm_state=load_vm_state(STATE))
            raise ValueError("forced Aspis policy is unavailable")
        policy = json.loads(expected)
        workspace_root = resolve_workspace_root(STATE, policy)
        fp = toolchain_fingerprint()

        force_marker = STATE / "force-recreate"
        vm_state = load_vm_state(STATE)
        if force_marker.exists():
            write_health_status("recreating", reason="forced_by_mdm", policy=policy, policy_bytes=expected, vm_state=vm_state, vm_stale=True)
            delete_stale_vm(env, audit, "forced_by_mdm")
        elif vm_state is not None:
            stale, stale_reason = evaluate_vm_freshness(vm_state, policy, workspace_root, fp)
            if stale:
                write_health_status("recreating", reason=stale_reason, policy=policy, policy_bytes=expected, vm_state=vm_state, vm_stale=True)
                delete_stale_vm(env, audit, stale_reason)

        effective_policy = dict(policy)
        effective_policy["allowedWorkspaceRoot"] = workspace_root
        policy_file = STATE / "effective-policy.json"
        policy_file.write_text(json.dumps(effective_policy, sort_keys=True) + "\n", encoding="utf-8")

        vm_cpus, vm_memory_gib, vm_disk_gib = effective_vm_resources(policy)
        prepare_vm(env, policy_file, workspace_root, fp, expected, vm_cpus, vm_memory_gib, vm_disk_gib)
        if STOP.is_set() or read_policy(env) != expected:
            raise ValueError("forced policy changed during VM startup")

        # Stream guest aspis-authz JSONL decisions to the host audit log.
        journal_proc = start_journal_stream(env, audit)

        relay_cmd = [
            str(TOOLS / "python3"),
            "-I",
            str(INSTALL / "service/socket-relay.py"),
            str(SOCKET),
            str(raw_sock),
            "--socket-gid",
            str(gid),
        ]
        with subprocess.Popen(
            relay_cmd,
            cwd=STATE,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        ) as relay:
            threading.Thread(target=stream_process_lines, args=(relay, audit), daemon=True).start()
            announced = False
            deadline = time.monotonic() + 30
            last_heartbeat = 0.0
            last_journal_restart = 0.0
            try:
                while not STOP.wait(5):
                    if relay.poll() is not None:
                        raise ValueError("socket relay exited unexpectedly")
                    if journal_proc is None or journal_proc.poll() is not None:
                        now_check = time.monotonic()
                        if now_check - last_journal_restart >= 10.0:
                            audit.emit("audit_stream", "error", reason="restarting_journal_stream")
                            terminate(journal_proc)
                            journal_proc = start_journal_stream(env, audit)
                            last_journal_restart = now_check
                    if force_marker.exists():
                        write_health_status("recreating", reason="forced_by_mdm", policy=policy, policy_bytes=expected, vm_state=load_vm_state(STATE), vm_stale=True)
                        raise ValueError("VM recreate requested by scheduled maintenance")
                    if read_policy(env) != expected:
                        write_health_status("policy_unavailable", reason="policy_changed_or_withdrawn", policy=policy, policy_bytes=expected, vm_state=load_vm_state(STATE))
                        raise ValueError("forced policy changed or was withdrawn")
                    current_state = load_vm_state(STATE)
                    stale, stale_reason = evaluate_vm_freshness(current_state, policy, workspace_root, fp)
                    if stale:
                        write_health_status("recreating", reason=stale_reason, policy=policy, policy_bytes=expected, vm_state=current_state, vm_stale=True)
                        raise ValueError(f"VM lifecycle threshold reached: {stale_reason}")
                    now_mono = time.monotonic()
                    if not announced:
                        if listener_ready(gid):
                            write_health_status("healthy", reason="ready", policy=policy, policy_bytes=expected, vm_state=current_state, vm_stale=False)
                            last_heartbeat = now_mono
                            audit.emit(
                                "service_ready",
                                "info",
                                reason="ready",
                                policy_sha256=hashlib.sha256(expected).hexdigest()[:16],
                                max_vm_age_days=policy.get("maxVMAgeDays", 30),
                            )
                            announced = True
                        elif now_mono >= deadline:
                            raise ValueError("socket relay did not publish frontend socket")
                    elif now_mono - last_heartbeat >= 60.0:
                        write_health_status("healthy", reason="ready", policy=policy, policy_bytes=expected, vm_state=current_state, vm_stale=False)
                        last_heartbeat = now_mono
            finally:
                try:
                    remove_listener()
                finally:
                    terminate(relay)
    finally:
        terminate(journal_proc)
        if (raw_sock.parent / "colima.yaml").is_file():
            try:
                subprocess.run(
                    [str(COLIMA), "stop", PROFILE],
                    env=env,
                    cwd=STATE,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=70,
                    check=False,
                )
            except subprocess.TimeoutExpired:
                audit.emit("vm_stop", "error", reason="stop_timeout")


def main():
    audit = AuditLogger()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda _s, _f: STOP.set())

    try:
        env, gid = environment()
        lock = (STATE / "service.lock").open("w")
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except (OSError, KeyError, ValueError) as exc:
        audit.emit("startup", "error", reason="environment_invalid", detail=str(exc))
        sys.exit(1)

    try:
        while not STOP.is_set():
            try:
                serve(env, gid, audit)
            except (OSError, ValueError, json.JSONDecodeError) as exc:
                audit.emit("service_cycle", "error", reason="restarting", detail=str(exc))
                if not STOP.is_set():
                    write_health_status("degraded", reason="restarting", vm_state=load_vm_state(STATE))
                    STOP.wait(10)
    finally:
        write_health_status("stopped", reason="shutdown", vm_state=load_vm_state(STATE))
        lock.close()


if __name__ == "__main__":
    main()
