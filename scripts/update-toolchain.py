#!/usr/bin/env python3
"""Check and update pinned upstream versions & SHA-256 digests in toolchain-versions.json.

Covers stock Colima, stock Lima, Docker CLI (aarch64), and Sysbox CE (linux/arm64).
Uses only Python standard library modules and fails closed on non-HTTPS URLs or
upstream checksum mismatches.
"""

import argparse
import hashlib
import json
import os
import re
import sys
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
MANIFEST_PATH = REPO_ROOT / "toolchain-versions.json"
DOCKER_CLI_INDEX = "https://download.docker.com/mac/static/stable/aarch64/"
DOCKER_CLI_PATTERN = re.compile(r'href="(docker-cli_([0-9]+\.[0-9]+\.[0-9]+)\.tgz)"')


def http_get_bytes(url, accept=None, timeout=120):
    if not url.startswith("https://"):
        raise ValueError(f"refusing non-HTTPS URL: {url}")
    headers = {"User-Agent": "colima-aspis-toolchain-updater/1.0"}
    if accept:
        headers["Accept"] = accept
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if token and url.startswith("https://api.github.com/"):
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def sha256_url(url):
    if not url.startswith("https://"):
        raise ValueError(f"refusing non-HTTPS URL: {url}")
    req = urllib.request.Request(url, headers={"User-Agent": "colima-aspis-toolchain-updater/1.0"})
    digest = hashlib.sha256()
    with urllib.request.urlopen(req, timeout=300) as resp:
        while True:
            chunk = resp.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def parse_semver(version):
    clean = version.lstrip("v")
    parts = clean.split(".")
    if len(parts) != 3 or not all(p.isdigit() for p in parts):
        return None
    return tuple(int(p) for p in parts)


def parse_sha256sums(text, filename):
    for line in text.splitlines():
        parts = line.strip().split()
        if len(parts) >= 2 and parts[1].lstrip("*") == filename and re.fullmatch(r"[0-9a-fA-F]{64}", parts[0]):
            return parts[0].lower()
    return None


def github_latest_release(repo):
    raw = http_get_bytes(f"https://api.github.com/repos/{repo}/releases/latest", accept="application/vnd.github+json")
    data = json.loads(raw.decode("utf-8"))
    if data.get("prerelease") or data.get("draft"):
        raise ValueError(f"latest release for {repo} is draft or prerelease")
    return data


def find_asset(release, matcher):
    for asset in release.get("assets", []):
        name = asset.get("name", "")
        if matcher(name):
            return name, asset["browser_download_url"]
    return None, None


def verify_with_optional_sums(release, filename, computed_sha256):
    sums_name, sums_url = find_asset(
        release,
        lambda n: n.lower() in {"sha256sums", "sha256sums.txt", f"{filename}.sha256", f"{filename}.sha256sum"},
    )
    if not sums_url:
        return
    sums_text = http_get_bytes(sums_url).decode("utf-8", errors="replace")
    expected = parse_sha256sums(sums_text, filename)
    if expected and expected != computed_sha256:
        raise ValueError(f"SHA-256 mismatch for {filename} against {sums_name}: expected {expected}, got {computed_sha256}")


def check_colima(current):
    rel = github_latest_release("abiosoft/colima")
    tag = rel["tag_name"]
    if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", tag):
        return current, False
    if tag == current["version"]:
        return current, False
    name, url = find_asset(rel, lambda n: n == "colima-Darwin-arm64")
    if not url:
        raise ValueError(f"colima {tag} missing colima-Darwin-arm64 asset")
    digest = sha256_url(url)
    verify_with_optional_sums(rel, name, digest)
    return {"version": tag, "url": url, "sha256": digest}, True


def check_lima(current):
    rel = github_latest_release("lima-vm/lima")
    tag = rel["tag_name"]
    ver = tag.lstrip("v")
    if parse_semver(ver) is None or ver == current["version"]:
        return current, False
    expected_name = f"lima-{ver}-Darwin-arm64.tar.gz"
    name, url = find_asset(rel, lambda n: n == expected_name)
    if not url:
        raise ValueError(f"lima {tag} missing {expected_name} asset")
    digest = sha256_url(url)
    verify_with_optional_sums(rel, name, digest)
    return {"version": ver, "url": url, "sha256": digest}, True


def parse_latest_docker_cli(index_html):
    candidates = []
    for filename, ver in DOCKER_CLI_PATTERN.findall(index_html):
        sv = parse_semver(ver)
        if sv is not None:
            candidates.append((sv, ver, filename))
    if not candidates:
        return None, None
    candidates.sort()
    _, ver, filename = candidates[-1]
    return ver, filename


def check_docker_cli(current):
    html = http_get_bytes(DOCKER_CLI_INDEX).decode("utf-8", errors="replace")
    ver, filename = parse_latest_docker_cli(html)
    if not ver or ver == current["version"]:
        return current, False
    url = DOCKER_CLI_INDEX + filename
    digest = sha256_url(url)
    return {"version": ver, "url": url, "sha256": digest}, True


def check_sysbox(current):
    rel = github_latest_release("nestybox/sysbox")
    tag = rel["tag_name"]
    ver = tag.lstrip("v")
    if parse_semver(ver) is None or ver == current["version"]:
        return current, False
    pattern = re.compile(rf"^sysbox-ce_{re.escape(ver)}[.-].*arm64\.deb$")
    name, url = find_asset(rel, lambda n: bool(pattern.match(n)))
    if not url:
        raise ValueError(f"sysbox {tag} missing linux arm64 .deb asset")
    digest = sha256_url(url)
    verify_with_optional_sums(rel, name, digest)
    return {"version": ver, "filename": name, "url": url, "sha256": digest}, True


def main():
    parser = argparse.ArgumentParser(description="Update pinned Aspis toolchain versions.")
    parser.add_argument("--manifest", default=str(MANIFEST_PATH), help="Path to toolchain-versions.json")
    parser.add_argument("--write", action="store_true", help="Write updated versions back to manifest")
    args = parser.parse_args()

    manifest_path = Path(args.manifest)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    changes = []

    for key, checker in (
        ("colima", check_colima),
        ("lima", check_lima),
        ("dockerCli", check_docker_cli),
        ("sysbox", check_sysbox),
    ):
        updated, changed = checker(manifest[key])
        if changed:
            changes.append(f"{key}: {manifest[key]['version']} -> {updated['version']}")
            manifest[key] = updated

    if not changes:
        print("All tracked toolchain components are up to date.")
        return 0

    for line in changes:
        print(f"Update available: {line}")

    if args.write:
        tmp = manifest_path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        tmp.replace(manifest_path)
        print(f"Updated {manifest_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
