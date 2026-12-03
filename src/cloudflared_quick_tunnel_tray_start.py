"""Start the tray for active local desktops or restart running tray units."""

import os
import pwd
import subprocess
import sys
from pathlib import Path

TRAY = "cloudflared-quick-tunnel-indicator.service"
POLICY = Path("/usr/sbin/policy-rc.d")
RUNTIME = Path("/run/user")


def run(*args, capture=False):
    return subprocess.run(args, text=True, capture_output=capture, check=False)


def desktop_users():
    listing = run("loginctl", "list-sessions", "--no-legend", "--no-pager", capture=True)
    if listing.returncode:
        return
    for row in listing.stdout.splitlines():
        if not row.split():
            continue
        session = run("loginctl", "show-session", "--property=User", "--property=Type",
                      "--property=Remote", "--property=Active",
                      "--", row.split()[0], capture=True)
        if session.returncode:
            continue
        info = dict(line.split("=", 1) for line in session.stdout.splitlines() if "=" in line)
        uid = info.get("User", "")
        if (uid.isascii() and uid.isdecimal() and info.get("Remote") == "no" and
                info.get("Active") == "yes" and info.get("Type") in ("x11", "wayland")):
            yield int(uid)


def manage(action):
    if os.access(POLICY, os.X_OK) and run(str(POLICY), TRAY, action).returncode not in (0, 104):
        return
    users = set(desktop_users()) if action == "start" else {
        int(entry.name) for entry in RUNTIME.glob("[0-9]*") if entry.name.isdecimal()
    }
    for uid in sorted(users - {0}):
        runtime = RUNTIME / str(uid)
        if not (runtime / "bus").is_socket():
            continue
        try:
            user = pwd.getpwuid(uid).pw_name
        except KeyError:
            continue
        manager = ("runuser", "-u", user, "--", "env", f"XDG_RUNTIME_DIR={runtime}",
                   f"DBUS_SESSION_BUS_ADDRESS=unix:path={runtime}/bus", "systemctl", "--user")
        reload = run(*manager, "daemon-reload", capture=True)
        if reload.returncode:
            continue  # The user can log out while the package is running.
        state = run(*manager, "show", "--property=LoadState", "--value", TRAY, capture=True)
        if not state.returncode and state.stdout.strip() == "loaded":
            run(*manager, "--no-block", action, TRAY)


if __name__ == "__main__":
    if sys.argv[1:] not in (["start"], ["try-restart"]):
        raise SystemExit(2)
    try:
        manage(sys.argv[1])
    except OSError as exc:
        print(f"Quick Tunnel tray startup deferred: {exc}", file=sys.stderr)
