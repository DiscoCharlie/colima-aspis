#!/usr/bin/env python3
"""Supervise the Jamf-managed Aspis Colima VM, lifecycle rotation, and audit stream."""

import fcntl
import grp
import hashlib
import json
import os
import pwd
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


def toolchain_fingerprint(colima_bin=COLIMA, limactl_bin=LIMACTL, authz_bin=AUTHZ_BIN):
    """Compute a deterministic fingerprint of the installed stock toolchain and AuthZ binary."""
    digest = hashlib.sha256()
    for binary in (colima_bin, limactl_bin, authz_bin):
        p = Path(binary)
        digest.update(p.name.encode("utf-8"))
        digest.update(b"\x00")
        if p.is_file():
            digest.update(hashlib.sha256(p.read_bytes()).digest())
    return digest.hexdigest()[:16]


def evaluate_vm_freshness(vm_state, policy, expected_workspace, expected_fingerprint, now=None):
    """Return (needs_recreate, reason) by checking generation, age, workspace, and toolchain."""
    if not isinstance(vm_state, dict):
        return True, "vm_state_missing"

    if vm_state.get("workspaceRoot") != expected_workspace:
        return True, "workspace_changed"

    if expected_fingerprint and vm_state.get("toolchainFingerprint") != expected_fingerprint:
        return True, "toolchain_updated"

    current_gen = vm_state.get("vmGeneration")
    min_gen = policy.get("minVMGeneration", 1)
    if not isinstance(current_gen, int) or current_gen < min_gen:
        return True, "vm_generation_outdated"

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
    for marker in (STATE / "vm-state.json", STATE / "force-recreate"):
        try:
            marker.unlink()
        except FileNotFoundError:
            pass


def prepare_vm(env, policy_file, workspace_root, vm_gen, fp, expected_policy_bytes):
    deadline = time.monotonic() + 600
    cmd = [
        "/bin/sh",
        str(INSTALL / "service/prepare-vm.sh"),
        str(policy_file),
        workspace_root,
        str(vm_gen),
        fp,
        str(STATE / "vm-state.json"),
    ]
    with subprocess.Popen(cmd, env=env, cwd=STATE, stdin=subprocess.DEVNULL, start_new_session=True) as setup:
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
    try:
        expected = read_policy(env)
        if not expected or STOP.is_set():
            raise ValueError("forced Aspis policy is unavailable")
        policy = json.loads(expected)
        workspace_root = resolve_workspace_root(STATE, policy)
        fp = toolchain_fingerprint()

        force_marker = STATE / "force-recreate"
        vm_state = load_vm_state(STATE)
        if force_marker.exists():
            delete_stale_vm(env, audit, "forced_by_mdm")
        elif vm_state is not None:
            stale, stale_reason = evaluate_vm_freshness(vm_state, policy, workspace_root, fp)
            if stale:
                delete_stale_vm(env, audit, stale_reason)

        effective_policy = dict(policy)
        effective_policy["allowedWorkspaceRoot"] = workspace_root
        policy_file = STATE / "effective-policy.json"
        policy_file.write_text(json.dumps(effective_policy, sort_keys=True) + "\n", encoding="utf-8")

        prepare_vm(env, policy_file, workspace_root, policy["minVMGeneration"], fp, expected)
        if STOP.is_set() or read_policy(env) != expected:
            raise ValueError("forced policy changed during VM startup")

        # Stream guest aspis-authz JSONL decisions to the host audit log.
        journal_proc = subprocess.Popen(
            [str(COLIMA), "ssh", "--profile", PROFILE, "--", "journalctl", "-u", "aspis-authz", "-f", "-n", "0", "-o", "cat", "--no-pager"],
            env=env,
            cwd=STATE,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        threading.Thread(target=stream_process_lines, args=(journal_proc, audit), daemon=True).start()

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
            try:
                while not STOP.wait(5):
                    if relay.poll() is not None:
                        raise ValueError("socket relay exited unexpectedly")
                    if force_marker.exists():
                        raise ValueError("VM recreate requested by scheduled maintenance")
                    if read_policy(env) != expected:
                        raise ValueError("forced policy changed or was withdrawn")
                    current_state = load_vm_state(STATE)
                    stale, stale_reason = evaluate_vm_freshness(current_state, policy, workspace_root, fp)
                    if stale:
                        raise ValueError(f"VM lifecycle threshold reached: {stale_reason}")
                    if not announced:
                        if listener_ready(gid):
                            audit.emit(
                                "service_ready",
                                "info",
                                reason="ready",
                                policy_sha256=hashlib.sha256(expected).hexdigest()[:16],
                                vm_generation=policy["minVMGeneration"],
                            )
                            announced = True
                        elif time.monotonic() >= deadline:
                            raise ValueError("socket relay did not publish frontend socket")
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
                    STOP.wait(10)
    finally:
        lock.close()


if __name__ == "__main__":
    main()
