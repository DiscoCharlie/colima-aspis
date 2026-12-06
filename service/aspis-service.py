#!/usr/bin/env python3
"""Supervise the Jamf-managed Aspis endpoint and its private Colima VM."""

import fcntl
import grp
import hashlib
import json
import os
import pwd
import re
import signal
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path


INSTALL = Path("/Library/Application Support/Aspis")
STATE = Path("/private/var/db/aspis")
FRONT = Path("/private/var/db/aspis-gateway")
SOCKET = FRONT / "docker.sock"
TOOLS = INSTALL / "toolchain/bin"
COLIMA = TOOLS / "colima"
READER = INSTALL / "bin/aspis-managed-registry"
PROFILE = "aspis"
BOOTSTRAP_HOSTS = "ports.ubuntu.com\ndownload.docker.com\n"
STOP = threading.Event()
IMAGE_REF = re.compile(r"[a-z0-9][a-z0-9-]*(?:\.[a-z0-9][a-z0-9-]*)+/[a-z0-9][a-z0-9._/-]*@sha256:[a-f0-9]{64}")
REPOSITORY_PREFIX = re.compile(r"[a-z0-9][a-z0-9-]*(?:\.[a-z0-9][a-z0-9-]*)+/[a-z0-9][a-z0-9._/-]*")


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

    for path in (COLIMA, TOOLS / "limactl", TOOLS / "docker", TOOLS / "python3", READER,
                 INSTALL / "service/aspis-service.py", INSTALL / "service/prepare-vm.sh",
                 INSTALL / "docker-gateway.py", INSTALL / "network/egress-proxy.py",
                 INSTALL / "registry-policy.sh", INSTALL / "colima.yaml"):
        trusted_installed_file(path)

    env = {"PATH": f"{TOOLS}:/usr/bin:/bin:/usr/sbin:/sbin", "LANG": "en_US.UTF-8"}
    for key, dirname in {"HOME": "home", "COLIMA_HOME": "c", "COLIMA_CACHE_HOME": "cache",
                         "DOCKER_CONFIG": "docker", "TMPDIR": "tmp"}.items():
        directory = STATE / dirname
        directory.mkdir(mode=0o700, exist_ok=True)
        if stat.S_IMODE(protected_path(directory, uid, stat.S_ISDIR).st_mode) != 0o700:
            raise ValueError(f"{directory} must be private to _aspis")
        env[key] = str(directory)
    return env, group.gr_gid


def read_policy(env):
    try:
        result = subprocess.run([READER, "--read-service"], env=env, capture_output=True, timeout=5)
    except (OSError, subprocess.TimeoutExpired):
        return b""
    return result.stdout if result.returncode == 0 else b""


def policy_inputs(snapshot):
    policy = json.loads(snapshot)
    if not isinstance(policy, dict) or type(policy.get("version")) is not int:
        raise ValueError("invalid service policy snapshot")
    if policy["version"] == 1 and set(policy) == {"version", "registryHosts", "approvedImage"}:
        references = [policy["approvedImage"]]
    elif policy["version"] == 2 and set(policy) == {"version", "registryHosts", "approvedImages"}:
        references = policy["approvedImages"]
    elif policy["version"] == 3 and set(policy) == {"version", "registryHosts", "approvedRepositoryPrefixes"}:
        references = policy["approvedRepositoryPrefixes"]
    elif policy["version"] == 4 and set(policy) == {
            "version", "registryHosts", "approvedRepositoryPrefixes", "signatureBaseURL", "trustedSignerPublicKey"}:
        references = policy["approvedRepositoryPrefixes"]
        if not all(isinstance(policy[key], str) and policy[key] for key in ("signatureBaseURL", "trustedSignerPublicKey")):
            raise ValueError("signed policy requires a CI signer and signature URL")
    elif policy["version"] == 5 and set(policy) == {"version", "registryHosts", "approvedImagesURL"}:
        if not isinstance(policy["approvedImagesURL"], str) or not policy["approvedImagesURL"]:
            raise ValueError("GitHub policy requires an approval list URL")
        references = []
    else:
        raise ValueError("invalid service policy snapshot")

    hosts = policy["registryHosts"]
    repository_mode = policy["version"] in {3, 4}
    pattern = REPOSITORY_PREFIX if repository_mode else IMAGE_REF
    minimum = 0 if policy["version"] == 5 else 1
    if (not isinstance(references, list) or not minimum <= len(references) <= 16
            or not all(isinstance(reference, str) and pattern.fullmatch(reference) for reference in references)
            or len(set(references)) != len(references)
            or not isinstance(hosts, list) or not hosts
            or not all(isinstance(host, str) and re.fullmatch(r"[a-z0-9][a-z0-9.-]+", host) for host in hosts)):
        raise ValueError("invalid service policy snapshot")
    for reference in references:
        image_host = reference.split("/", 1)[0]
        catalog_host = "registry-1.docker.io" if image_host in {"docker.io", "index.docker.io"} else image_host
        if catalog_host not in hosts:
            raise ValueError("approved image registry is not in the forced allowlist")
    images, prefixes = ([], references) if repository_mode else (references, [])
    return images, prefixes, "\n".join(hosts) + "\n"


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
    return (stat.S_ISSOCK(info.st_mode) and info.st_uid == os.getuid()
            and info.st_gid == gid and stat.S_IMODE(info.st_mode) == 0o660)


def terminate(proc, process_group=False):
    if proc.poll() is not None:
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


def prepare(env, snapshot, images, expected):
    # Colima and its downloads can take longer than the policy polling period.
    deadline = time.monotonic() + 600
    with subprocess.Popen(["/bin/sh", INSTALL / "service/prepare-vm.sh", snapshot, *images],
                          env=env, cwd=STATE, stdin=subprocess.DEVNULL, start_new_session=True) as setup:
        try:
            while setup.poll() is None:
                if STOP.wait(3) or read_policy(env) != expected:
                    raise ValueError("startup interrupted or forced policy changed")
                if time.monotonic() >= deadline:
                    raise ValueError("Colima preparation timed out")
            if setup.returncode:
                raise ValueError(f"Colima preparation failed ({setup.returncode})")
        finally:
            terminate(setup, process_group=True)


def set_egress_hosts(hosts):
    pending = STATE / "egress-hosts.new"
    pending.write_text(hosts)
    pending.replace(STATE / "egress-hosts")


def serve(env, gid, proxy=None):
    raw = Path(env["COLIMA_HOME"]) / PROFILE / "docker.sock"
    remove_listener()
    try:
        expected = read_policy(env)
        if not expected or STOP.is_set():
            raise ValueError("forced service policy is unavailable")
        images, prefixes, hosts = policy_inputs(expected)
        policy = json.loads(expected)
        snapshot = STATE / "applied-service-policy.json"
        registry_hosts = STATE / "applied-registry-hosts"
        snapshot.write_bytes(expected)
        registry_hosts.write_text(hosts)
        if proxy is not None:
            set_egress_hosts(hosts + BOOTSTRAP_HOSTS)
        prepare(env, registry_hosts, images, expected)
        if proxy is not None:
            set_egress_hosts(hosts)
            if proxy.poll() is not None:
                raise ValueError("the host egress proxy exited")
        if STOP.is_set() or read_policy(env) != expected:
            raise ValueError("forced service policy changed during startup")

        command = [TOOLS / "python3", "-I", INSTALL / "docker-gateway.py", SOCKET, raw, *images,
                   "--managed-policy", READER, snapshot, "--service-policy", "--ownership-dir", STATE,
                   "--socket-gid", str(gid)]
        if prefixes or policy["version"] == 5:
            command.extend(["--docker-cli", TOOLS / "docker"])
        for prefix in prefixes:
            command.extend(["--repository-prefix", prefix])
        if policy["version"] == 4:
            key = STATE / "trusted-signer.pem"
            key.write_text(policy["trustedSignerPublicKey"])
            command.extend(["--signature", policy["signatureBaseURL"], key])
        with subprocess.Popen(command, cwd=STATE, env=env, stdin=subprocess.DEVNULL) as gateway:
            announced = False
            deadline = time.monotonic() + 45
            try:
                while not STOP.wait(3):
                    if gateway.poll() is not None:
                        raise ValueError("the Docker gateway exited")
                    if proxy is not None and proxy.poll() is not None:
                        raise ValueError("the host egress proxy exited")
                    if read_policy(env) != expected:
                        raise ValueError("forced service policy changed or was withdrawn")
                    if not announced:
                        if listener_ready(gid):
                            print(f"Aspis ready at {SOCKET}; policy SHA-256 {hashlib.sha256(expected).hexdigest()}", flush=True)
                            announced = True
                        elif time.monotonic() >= deadline:
                            raise ValueError("the Docker gateway did not publish its restricted socket")
            finally:
                try:
                    remove_listener()
                finally:
                    terminate(gateway)
    finally:
        if (raw.parent / "colima.yaml").is_file():
            try:
                result = subprocess.run([COLIMA, "stop", PROFILE], env=env, cwd=STATE,
                                        stdin=subprocess.DEVNULL, timeout=70)
                if result.returncode:
                    print("Aspis could not stop the managed VM; check Colima state.", file=sys.stderr)
            except (OSError, subprocess.TimeoutExpired):
                print("Aspis could not confirm shutdown of the managed VM.", file=sys.stderr)


def main():
    os.umask(0o077)
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: STOP.set())
    try:
        env, gid = environment()
        with (STATE / "service.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            env["ASPIS_PROXY_SOCKET"] = str(STATE / "egress.sock")
            set_egress_hosts("")
            command = [TOOLS / "python3", "-I", INSTALL / "network/egress-proxy.py",
                       env["ASPIS_PROXY_SOCKET"], STATE / "egress-hosts"]
            with subprocess.Popen(command, env=env, stdin=subprocess.DEVNULL) as proxy:
                try:
                    serve(env, gid, proxy)
                finally:
                    terminate(proxy)
    except (KeyError, ValueError, OSError, subprocess.SubprocessError) as error:
        print(f"Aspis: {error}", file=sys.stderr)
        return 0 if STOP.is_set() else 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
