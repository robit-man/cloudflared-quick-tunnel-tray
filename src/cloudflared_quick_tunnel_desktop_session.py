"""Discover the authenticated user's local graphical session from SSH."""

import os
import re
import stat
import subprocess
from pathlib import Path


class DesktopSessionError(Exception):
    pass


def output(command, *args, environment=None):
    try:
        return subprocess.run(
            [command, *args], env=environment, capture_output=True, text=True,
            stdin=subprocess.DEVNULL, timeout=2, check=True,
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def session_properties(session):
    if not re.fullmatch(r"[A-Za-z0-9_-]+", session):
        return {}
    raw = output(
        "/usr/bin/loginctl", "show-session", session, "--no-pager", "-p", "User",
        "-p", "Type", "-p", "Active", "-p", "Remote", "-p", "LockedHint", "-p", "Display",
    )
    return dict(line.split("=", 1) for line in raw.splitlines() if "=" in line)


def own_graphical_session(properties):
    return (
        properties.get("User") == str(os.geteuid())
        and properties.get("Type") in ("x11", "wayland")
        and properties.get("Remote") == "no"
        and properties.get("Active") == "yes"
    )


def check_session(settings):
    properties = session_properties(settings["session"])
    expected_type = "wayland" if settings.get("backend") == "wayland" else "x11"
    if not own_graphical_session(properties) or properties["Type"] != expected_type:
        raise DesktopSessionError("The host desktop session ended or switched users.")
    if properties.get("LockedHint") != "no":
        raise DesktopSessionError("Unlock the host desktop and retry.")


def owned_path(path, predicate):
    try:
        info = path.stat()
        return predicate(info.st_mode) and info.st_uid == os.geteuid() and not info.st_mode & 0o022
    except OSError:
        return False


def owned_session_socket(path):
    try:
        info = path.lstat()
        return stat.S_ISSOCK(info.st_mode) and info.st_uid == os.geteuid()
    except OSError:
        return False


def discover():
    if not hasattr(os, "geteuid") or not Path("/run/systemd/seats").is_dir():
        raise DesktopSessionError("No automatic desktop provider is available on this host.")

    uid = str(os.geteuid())
    listed = output("/usr/bin/loginctl", "list-sessions", "--no-legend", "--no-pager")
    sessions = []
    for line in listed.splitlines():
        fields = line.split()
        if len(fields) < 2 or fields[1] != uid:
            continue
        properties = session_properties(fields[0])
        if own_graphical_session(properties):
            sessions.append((fields[0], properties))
    if len(sessions) != 1:
        raise DesktopSessionError("Sign in to one local graphical desktop as this user and retry.")

    session, properties = sessions[0]
    if properties.get("LockedHint") != "no":
        raise DesktopSessionError("Unlock the host desktop and retry.")
    runtime = Path("/run/user") / uid
    bus = runtime / "bus"
    if not owned_path(runtime, stat.S_ISDIR):
        raise DesktopSessionError("The local graphical session is unavailable.")
    # The user bus socket is commonly mode 666 inside the private runtime directory.
    try:
        bus_info = bus.stat()
        has_bus = stat.S_ISSOCK(bus_info.st_mode) and bus_info.st_uid == os.geteuid()
    except OSError:
        has_bus = False

    if properties["Type"] == "wayland":
        if not has_bus:
            raise DesktopSessionError("The Wayland session bus is unavailable.")
        # Mutter can make its socket group-writable inside the private runtime directory.
        sockets = [path.name for path in runtime.glob("wayland-*") if owned_session_socket(path)]
        settings = {"backend": "wayland", "session": session, "runtime": str(runtime)}
        if len(sockets) == 1:
            settings["wayland_display"] = sockets[0]
        return settings

    environment = {"XDG_RUNTIME_DIR": str(runtime), "DBUS_SESSION_BUS_ADDRESS": f"unix:path={bus}"}
    raw = output("/usr/bin/systemctl", "--user", "show-environment", environment=environment) if has_bus else ""
    values = dict(line.split("=", 1) for line in raw.splitlines() if "=" in line)
    display = properties.get("Display") or values.get("DISPLAY", "")
    authority = next((path for path in (
        Path(values.get("XAUTHORITY", "")), runtime / "gdm/Xauthority", Path.home() / ".Xauthority",
    ) if path.is_absolute() and owned_path(path, stat.S_ISREG)), None)
    if not re.fullmatch(r":\d+(?:\.\d+)?", display) or authority is None:
        raise DesktopSessionError("The local X11 display is unavailable.")
    return {"backend": "x11", "session": session, "display": display, "authority": str(authority)}
