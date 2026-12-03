"""Persistent Relay preferences and the last launch state."""

from __future__ import annotations

import json
import os
import re
import socket
import tempfile
from dataclasses import asdict, dataclass, replace
from pathlib import Path


VERSION = "2.12.2"
RELAY_SETTINGS = ("start_at_boot", "restart_after_update")
LINUX_STATE = Path("/var/lib/cloudflared-quick-tunnel")
LINUX_SOCKET = Path("/run/cloudflared-quick-tunnel/control.sock")


@dataclass(frozen=True)
class RelaySettings:
    start_at_boot: bool = True
    restart_after_update: bool = True
    running: bool = False
    launch_stamp: str = ""
    owner: str = ""

    def for_broker_start(self, boot: str) -> RelaySettings:
        should_start = self.start_at_boot if self.launch_stamp != boot else self.running and self.restart_after_update
        return replace(self, running=should_start, launch_stamp=boot)

    def for_desktop_start(self, *, login: bool = False, updated: bool = False) -> RelaySettings:
        if login or not self.launch_stamp:
            should_start = self.start_at_boot
        else:
            should_start = (updated or self.launch_stamp != VERSION) and self.running and self.restart_after_update
        return replace(self, running=should_start, launch_stamp=VERSION)

    @classmethod
    def read(cls, path: Path) -> RelaySettings | None:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return None
        if (not isinstance(data, dict) or any(type(data.get(key)) is not bool for key in (*RELAY_SETTINGS, "running"))
                or not all(isinstance(data.get(key), str) for key in ("launch_stamp", "owner"))):
            raise ValueError("Invalid Relay settings")
        return cls(**{key: data[key] for key in (*RELAY_SETTINGS, "running", "launch_stamp", "owner")})

    def write(self, path: Path) -> None:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as target:
            temporary = Path(target.name)
            try:
                json.dump(asdict(self), target)
                target.flush()
                os.fsync(target.fileno())
                target.close()
                temporary.replace(path)
            finally:
                temporary.unlink(missing_ok=True)


def linux_boot_id() -> str:
    return Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()


def linux_settings_path(uid: int, directory: Path = LINUX_STATE) -> Path:
    return directory / f"relay-settings-{uid}"


def migrate_linux_settings(directory: Path = LINUX_STATE, socket_path: Path = LINUX_SOCKET) -> None:
    """Record the old broker's running Relay slots before stopping it for an upgrade."""
    import pwd

    ids = {int(path.name[6:]) for path in directory.glob("relay-*") if re.fullmatch(r"relay-[1-9][0-9]*", path.name)}
    if not ids or all(linux_settings_path(uid, directory).exists() for uid in ids):
        return
    running = set()
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as broker:
            broker.settimeout(20)
            broker.connect(str(socket_path))
            broker.sendall(b'{"action":"slots"}\n')
            with broker.makefile("rb") as result:
                response = json.loads(result.readline(1024 * 1024))
        if isinstance(response, dict) and response.get("ok"):
            running = {slot["owner_uid"] for slot in response["slots"]
                       if slot.get("mode") == "relay-tty" and slot.get("state") in {"ready", "starting"}}
    except (FileNotFoundError, ConnectionRefusedError):
        pass
    boot = linux_boot_id()
    for uid in ids:
        path = linux_settings_path(uid, directory)
        if not path.exists():
            try:
                owner = pwd.getpwuid(uid).pw_name
            except KeyError:
                continue
            RelaySettings(running=uid in running, launch_stamp=boot, owner=owner).write(path)


if __name__ == "__main__":
    if os.geteuid():
        raise SystemExit("Relay settings migration requires root")
    migrate_linux_settings()
