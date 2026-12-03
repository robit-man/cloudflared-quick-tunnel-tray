#!/usr/bin/python3
"""Compare and install revisions from the project's GitHub main branch."""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener


REPOSITORY = "robit-man/quick-tunnel"
LEGACY_REPOSITORY = "robit-man/cloudflared-quick-tunnel-tray"
COMMIT_URL = f"https://api.github.com/repos/{REPOSITORY}/commits/main"
GIT_REFS_URL = f"https://github.com/{REPOSITORY}.git/info/refs?service=git-upload-pack"
ARCHIVE_URL = f"https://codeload.github.com/{REPOSITORY}/tar.gz"
RELEASE_URL = f"https://api.github.com/repos/{REPOSITORY}/releases/latest"
ASSET_URL = f"https://github.com/{REPOSITORY}/releases/download"
DEB_PACKAGE = "quick-tunnel"
LEGACY_DEB_PACKAGE = "cloudflared-quick-tunnel-tray"
INSTALLED_REVISION = Path("/usr/local/share/cloudflared-quick-tunnel/revision")
BROKER_SOCKET = "/run/cloudflared-quick-tunnel/control.sock"
CTL = "/usr/local/bin/cloudflared-quick-tunnelctl"
PACKAGE_CTL = "/usr/bin/cloudflared-quick-tunnelctl"
REVISION = re.compile(r"[0-9a-f]{40}")
ARCHIVE_LIMIT = 8 * 1024 * 1024
SOURCE_LIMIT = 32 * 1024 * 1024
PACKAGE_LIMIT = 128 * 1024 * 1024


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class ReleaseAssetRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        target = urlsplit(newurl)
        if (target.scheme != "https" or target.netloc not in {
            "github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com"
        }):
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def download(url: str, maximum: int, accept: str) -> bytes:
    request = Request(url, headers={
        "Accept": accept,
        "User-Agent": "quick-tunnel",
        "Cache-Control": "no-cache",
    })
    opener = build_opener(NoRedirect())
    try:
        response = opener.open(request, timeout=12)
    except HTTPError as error:
        if error.code != 404 or f"/{REPOSITORY}/" not in url:
            raise
        error.close()
        # A transition release can install before the GitHub repository is renamed.
        legacy = url.replace(f"/{REPOSITORY}/", f"/{LEGACY_REPOSITORY}/", 1)
        response = opener.open(Request(legacy, headers=dict(request.header_items())), timeout=12)
    with response:
        payload = response.read(maximum + 1)
    if len(payload) > maximum:
        raise ValueError("GitHub response exceeds the download limit")
    return payload


def latest_revision() -> str:
    try:
        revision = download(COMMIT_URL, 128, "application/vnd.github.sha").decode("ascii").strip()
    except HTTPError as exc:
        if exc.code not in (403, 429):
            raise
        # Git's read-only reference listing works independently of the REST API quota.
        advertisement = download(GIT_REFS_URL, 512 * 1024, "application/x-git-upload-pack-advertisement")
        revision = main_git_ref(advertisement)
    if not REVISION.fullmatch(revision):
        raise ValueError("GitHub returned an invalid commit ID")
    return revision


def main_git_ref(advertisement: bytes) -> str:
    offset = 0
    while offset + 4 <= len(advertisement):
        prefix = advertisement[offset:offset + 4]
        if not re.fullmatch(rb"[0-9a-f]{4}", prefix):
            break
        length = int(prefix, 16)
        if length == 0:
            offset += 4
            continue
        if length < 4 or offset + length > len(advertisement):
            break
        record = advertisement[offset + 4:offset + length].split(b"\0", 1)[0].rstrip(b"\n")
        match = re.fullmatch(rb"([0-9a-f]{40}) refs/heads/main", record)
        if match:
            return match[1].decode("ascii")
        offset += length
    raise ValueError("GitHub did not advertise a valid main branch revision.")


def installed_revision() -> str | None:
    try:
        revision = INSTALLED_REVISION.read_text(encoding="ascii").strip()
    except (FileNotFoundError, UnicodeError):
        return None
    return revision if REVISION.fullmatch(revision) else None


def unpack_source(archive: bytes, revision: str, project: Path) -> None:
    roots = {f"{repository.rsplit('/', 1)[1]}-{revision}" for repository in (REPOSITORY, LEGACY_REPOSITORY)}
    archive_root = None
    remaining = SOURCE_LIMIT
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r|gz") as source:
        for member in source:
            root, *parts = member.name.split("/")
            if archive_root is None and root in roots:
                archive_root = root
            if root != archive_root or any(part in {"", ".", ".."} for part in parts):
                raise ValueError("Unexpected path in the GitHub source archive")
            if not parts and member.isdir():
                continue
            destination = project.joinpath(*parts)
            if member.isdir():
                destination.mkdir(parents=True, exist_ok=True)
                continue
            if not parts or not member.isfile() or member.issparse() or not 0 <= member.size <= remaining:
                raise ValueError("Unsupported entry in the GitHub source archive")
            remaining -= member.size
            destination.parent.mkdir(parents=True, exist_ok=True)
            with source.extractfile(member) as incoming, destination.open("xb") as output:
                shutil.copyfileobj(incoming, output)
    if not (project / "install.sh").is_file():
        raise ValueError("The GitHub source archive is missing install.sh")
    (project / "REVISION").write_text(revision + "\n", encoding="ascii")


def install_latest() -> None:
    if os.geteuid() != 0:
        raise PermissionError("Installation requires administrator authorization")
    revision = latest_revision()
    if revision == installed_revision():
        print("Cloudflare Quick Tunnel is already up to date.", flush=True)
        return
    print(f"Installing Cloudflare Quick Tunnel revision {revision}.", flush=True)
    archive = download(f"{ARCHIVE_URL}/{revision}", ARCHIVE_LIMIT, "application/gzip")
    with tempfile.TemporaryDirectory(prefix="cloudflared-quick-tunnel-update-", dir="/run") as directory:
        project = Path(directory)
        unpack_source(archive, revision, project)
        subprocess.run(["/bin/sh", str(project / "install.sh")], cwd=project, check=True)


def tunnel_slots(*, strict=False) -> list[dict]:
    """Every user's tunnel, from the broker. Empty if the broker is down."""
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            connection.settimeout(20)
            connection.connect(BROKER_SOCKET)
            connection.sendall(b'{"action":"slots"}\n')
            data = bytearray()
            while b"\n" not in data and len(data) < 256 * 1024:
                chunk = connection.recv(65536)
                if not chunk:
                    break
                data.extend(chunk)
        reply = json.loads(bytes(data).split(b"\n", 1)[0])
    except FileNotFoundError:
        return []
    except (OSError, ValueError):
        if strict:
            raise ValueError("Could not check the broker for attached sessions.") from None
        return []
    slots = reply.get("slots") if isinstance(reply, dict) and reply.get("ok") else None
    if strict and (not isinstance(slots, list) or any(not isinstance(slot, dict) for slot in slots)):
        raise ValueError("The broker returned an invalid session list.")
    return [slot for slot in slots if isinstance(slot, dict)] if isinstance(slots, list) else []


def restore_command(slot: dict, ctl=CTL) -> list[str] | None:
    """The ctl command that starts SLOT's tunnel again as its owner."""
    user, mode, port = slot.get("owner_user"), slot.get("mode"), slot.get("port")
    if slot.get("state") not in ("starting", "ready") or not isinstance(user, str) or not user:
        return None
    runuser = shutil.which("runuser") or "/usr/sbin/runuser"
    if mode == "relay-tty":
        if slot.get("relay_settings") is not None:
            return None  # The updated broker applies the owner's restart preference.
        target = ["--relay"]
    elif mode == "browser-tty":
        target = ["--browser"]
    elif mode == "native" and type(port) is int and 1 <= port <= 65535:
        target = ["--port", str(port)]
    else:
        return None
    return [runuser, "-u", user, "--", ctl, "start", *target]


def restore_tunnels(slots, ctl=CTL):
    for slot in slots:
        command = restore_command(slot, ctl)
        if not command:
            continue
        result = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.PIPE, timeout=90, check=False)
        state = "restored" if result.returncode == 0 else f"not restored ({result.stderr.decode(errors='replace').strip()[:200]})"
        print(f"Tunnel for {command[2]} {state}.", flush=True)


def install_automatically() -> None:
    """Update the broker and restore its tunnels. qtty retains the shells."""
    revision = latest_revision()
    if revision == installed_revision():
        return
    slots = tunnel_slots()
    install_latest()
    restore_tunnels(slots)


def latest_package(arch):
    release = json.loads(download(RELEASE_URL, 512 * 1024, "application/vnd.github+json"))
    if not isinstance(release, dict) or release.get("draft") or release.get("prerelease"):
        raise ValueError("GitHub did not return a published stable release.")
    tag = release.get("tag_name")
    if not isinstance(tag, str) or not re.fullmatch(r"v\d+\.\d+\.\d+", tag, flags=re.ASCII):
        raise ValueError("GitHub returned an invalid release tag.")
    name = f"quick-tunnel-{arch}.deb"
    entries = release.get("assets")
    by_name = {entry.get("name"): entry for entry in entries
               if isinstance(entry, dict) and isinstance(entry.get("name"), str)} if isinstance(entries, list) else {}
    asset = by_name.get(name)
    size, digest = (asset.get("size"), asset.get("digest")) if asset else (None, None)
    if type(size) is not int or not 0 < size <= PACKAGE_LIMIT or not isinstance(digest, str) or not re.fullmatch(r"sha256:[a-f0-9]{64}", digest):
        raise ValueError(f"GitHub did not publish a SHA-256 digest for {name}.")
    return tag[1:], name, size, digest[7:]


def fetch_package(version, target, size, digest):
    request = Request(f"{ASSET_URL}/v{version}/{target.name}", headers={"User-Agent": DEB_PACKAGE})
    checksum = hashlib.sha256()
    remaining = size
    opener = build_opener(ReleaseAssetRedirect())
    try:
        response = opener.open(request, timeout=30)
    except HTTPError as error:
        if error.code != 404:
            raise
        error.close()
        legacy = request.full_url.replace(f"/{REPOSITORY}/", f"/{LEGACY_REPOSITORY}/", 1)
        response = opener.open(Request(legacy, headers=dict(request.header_items())), timeout=30)
    with response, target.open("xb") as package:
        while chunk := response.read(min(65536, remaining + 1)):
            remaining -= len(chunk)
            if remaining < 0:
                raise ValueError("The Debian package exceeds the published size.")
            checksum.update(chunk)
            package.write(chunk)
    if remaining or checksum.hexdigest() != digest:
        raise ValueError("The Debian package failed SHA-256 verification.")


def available_package():
    inventory = subprocess.run(
        ["/usr/bin/dpkg-query", "-W", "-f=${Package}\t${db:Status-Status}\t${Version}\n",
         DEB_PACKAGE, LEGACY_DEB_PACKAGE], text=True, capture_output=True, check=False,
    )
    versions = {name: version for line in inventory.stdout.splitlines()
                for name, status, version in [line.split("\t")] if status == "installed"}
    installed = DEB_PACKAGE if DEB_PACKAGE in versions else LEGACY_DEB_PACKAGE
    if installed not in versions:
        raise ValueError("Quick Tunnel is not installed as a Debian package.")
    arch = subprocess.check_output(["/usr/bin/dpkg", "--print-architecture"], text=True).strip()
    if arch not in ("amd64", "arm64"):
        raise ValueError(f"No Debian package published for {arch}.")
    version, name, size, digest = latest_package(arch)
    # The legacy bridge and the renamed package share a release version.
    comparison = "gt" if installed == DEB_PACKAGE else "ge"
    newer = subprocess.run(["/usr/bin/dpkg", "--compare-versions", version, comparison, versions[installed]], check=False)
    if newer.returncode == 1:
        return versions[installed], arch, None
    newer.check_returncode()
    return versions[installed], arch, (version, name, size, digest)


def install_package_automatically():
    if os.geteuid() != 0:
        raise PermissionError("Installation requires administrator authorization")
    _, arch, release = available_package()
    if release is None:
        return
    version, name, size, digest = release
    with tempfile.TemporaryDirectory(prefix="tty-package-", dir="/var/tmp") as directory:
        package = Path(directory) / name
        fetch_package(version, package, size, digest)
        fields = subprocess.check_output(
            ["/usr/bin/dpkg-deb", "--show", "--showformat=${Package}\t${Version}\t${Architecture}", str(package)],
            text=True,
        ).split("\t")
        if fields != [DEB_PACKAGE, version, arch]:
            raise ValueError("Downloaded Debian package metadata does not match the release.")
        slots = tunnel_slots(strict=True)
        print(f"Installing Quick Tunnel package {version}.", flush=True)
        os.chmod(directory, 0o755)
        subprocess.run(["/usr/bin/apt-get", "install", "-y", str(package)], check=True,
                       stdin=subprocess.DEVNULL, env={**os.environ, "DEBIAN_FRONTEND": "noninteractive",
                                                      "QUICK_TUNNEL_PACKAGE_CUTOVER": "1"})
    restore_tunnels(slots, PACKAGE_CTL)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true", help="check the public GitHub main branch")
    mode.add_argument("--check-package", action="store_true", help="check the latest stable Debian release")
    mode.add_argument("--install", action="store_true", help="install the latest revision as root")
    mode.add_argument("--auto", action="store_true",
                      help="install the latest revision as root and restore tunnels")
    mode.add_argument("--auto-package", action="store_true", help="install the latest Debian release and restore tunnels")
    args = parser.parse_args()
    try:
        if args.check:
            print(json.dumps({"installed": installed_revision(), "latest": latest_revision()}))
        elif args.check_package:
            installed, _, release = available_package()
            print(json.dumps({"installed": installed, "latest": release[0] if release else installed,
                              "updateAvailable": release is not None}))
        elif args.auto:
            install_automatically()
        elif args.auto_package:
            install_package_automatically()
        else:
            install_latest()
    except (OSError, ValueError, tarfile.TarError, subprocess.SubprocessError) as exc:
        print(f"Quick Tunnel update failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
