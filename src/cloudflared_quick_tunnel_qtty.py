#!/usr/bin/python3
"""qtty: terminal sessions that outlive SSH and browser connections.

Sessions live in a per-user holder process, so closing a browser, cycling a
Quick Tunnel, or dropping SSH only detaches them. Run qtty for a picker, or
qtty ls, new, attach and kill. Inside a session, Ctrl-] detaches.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import select
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import termios
import textwrap
import time
import tty
from dataclasses import asdict, dataclass
from pathlib import Path

# The installed command and its holder use the same /usr or /usr/local prefix.
_program = Path(__file__).resolve()
for _directory in (_program.parent, _program.parent.parent / "libexec"):
    if (_directory / "cloudflared_quick_tunnel_qtty_holder.py").is_file():
        sys.path.insert(0, str(_directory))
        break
from cloudflared_quick_tunnel_qtty_holder import (  # noqa: E402
    DETACH_KEY, NAME_RE, OSC_SESSION, Frames, frame, runtime_dir, serve,
)


def start_holder() -> None:
    if os.fork() == 0:
        os.setsid()
        if os.fork() == 0:
            null = os.open(os.devnull, os.O_RDWR)
            for fd in (0, 1, 2):
                os.dup2(null, fd)
            for sig in (signal.SIGHUP, signal.SIGPIPE):
                signal.signal(sig, signal.SIG_IGN)
            try:
                asyncio.run(serve())
            finally:
                os._exit(0)
        os._exit(0)
    os.wait()


def connect(start: bool = True) -> socket.socket:
    path = runtime_dir() / "control"
    for attempt in range(40):
        conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        if len(os.fsencode(path)) >= 108:
            raise SystemExit(f"qtty: socket path {path} is too long; set QTTY_DIR to a shorter directory")
        try:
            conn.connect(str(path))
            return conn
        except (FileNotFoundError, ConnectionRefusedError):
            conn.close()
            if not start:
                raise
            if attempt == 0:
                start_holder()
            time.sleep(0.05)
    raise SystemExit("qtty: could not start the session holder")


def receive(conn: socket.socket, parser: Frames) -> list[tuple[bytes, bytes]]:
    while True:
        chunk = conn.recv(65536)
        if not chunk:
            raise ConnectionError("qtty holder closed the connection")
        frames = parser.feed(chunk)
        if frames:
            return frames


def ask(request: dict, start: bool = True) -> dict:
    with connect(start) as conn:
        conn.sendall(frame(b"q", json.dumps(request).encode()))
        return json.loads(receive(conn, Frames())[0][1])


def sessions() -> list[dict]:
    try:
        return ask({"op": "list"}, start=False)["sessions"]
    except (FileNotFoundError, ConnectionRefusedError):
        return []


def free_name() -> str:
    used = {item["name"] for item in sessions()}
    return next(f"s{n}" for n in range(1, 1000) if f"s{n}" not in used)


def terminal_size() -> tuple[int, int]:
    try:
        size = os.get_terminal_size(sys.stdin.fileno())
        return size.columns, size.lines
    except OSError:
        return 80, 24


def attach(name: str, create: bool = False, cwd: str | None = None) -> str:
    """Bridge this terminal to a session. Returns why the attachment ended."""
    if os.environ.get("QTTY_SESSION"):
        print(f"qtty: already inside session {os.environ['QTTY_SESSION']}; detach with Ctrl-] first",
              file=sys.stderr)
        return "nested"
    cols, rows = terminal_size()
    conn = connect()
    request = {"op": "attach", "name": name, "create": create, "cols": cols, "rows": rows,
               "env": dict(os.environ), "cwd": cwd or os.getcwd()}
    conn.sendall(frame(b"q", json.dumps(request).encode()))
    parser = Frames()
    frames = receive(conn, parser)
    answer = json.loads(frames.pop(0)[1])
    if not answer.get("ok"):
        conn.close()
        print(f"qtty: {answer.get('error', 'attach failed')}", file=sys.stderr)
        return "missing"
    wake_read, wake_write = os.pipe()
    os.set_blocking(wake_write, False)
    previous = signal.signal(signal.SIGWINCH, lambda *_: os.write(wake_write, b"w"))
    saved = termios.tcgetattr(0) if os.isatty(0) else None
    if saved:
        tty.setraw(0)
    os.write(1, OSC_SESSION.format(name).encode())
    reason = "lost"
    try:
        pending = frames
        while True:
            for kind, payload in pending:
                if kind == b"d":
                    os.write(1, payload)
                elif kind == b"x":
                    return (reason := "exited")
                elif kind == b"k":
                    return (reason := "taken")
            pending = []
            ready = select.select([0, conn, wake_read], [], [])[0]
            if wake_read in ready:
                os.read(wake_read, 64)
                cols, rows = terminal_size()
                conn.sendall(frame(b"r", struct.pack("!HH", cols, rows)))
            if 0 in ready:
                data = os.read(0, 65536)
                if not data:
                    return (reason := "lost")
                before, key, _ = data.partition(DETACH_KEY)
                if before:
                    conn.sendall(frame(b"d", before))
                if key:
                    return (reason := "detached")
            if conn in ready:
                chunk = conn.recv(65536)
                if not chunk:
                    return (reason := "lost")
                pending = parser.feed(chunk)
    finally:
        conn.close()
        signal.signal(signal.SIGWINCH, previous)
        os.close(wake_read)
        os.close(wake_write)
        if saved:
            termios.tcsetattr(0, termios.TCSADRAIN, saved)
        messages = {"detached": "detached from", "exited": "session ended:", "taken": "attached elsewhere:"}
        note = messages.get(reason, "lost connection to")
        os.write(1, (OSC_SESSION.format("") + f"\x1b[0m\r\n[qtty: {note} {name}]\r\n").encode())


def ago(timestamp: float) -> str:
    seconds = max(0, int(time.time() - timestamp))
    for unit, size in (("d", 86400), ("h", 3600), ("m", 60)):
        if seconds >= size:
            return f"{seconds // size}{unit}"
    return f"{seconds}s"


def read_key() -> bytes:
    return os.read(0, 32)


def prompt_name(default: str) -> str | None:
    typed = ""
    while True:
        os.write(1, f"\r\x1b[2KName for the new session [{default}]: {typed}".encode())
        key = read_key()
        if key in (b"\r", b"\n"):
            name = typed or default
            if NAME_RE.fullmatch(name):
                return name
            typed = ""
        elif key in (b"\x1b", b"\x03"):
            return None
        elif key in (b"\x7f", b"\x08"):
            typed = typed[:-1]
        elif len(key) == 1 and 32 < key[0] < 127:
            typed += key.decode()


@dataclass(frozen=True)
class PickerItem:
    action: str
    label: str
    name: str | None = None
    command: tuple[str, ...] = ()


def multiplexer_listing(*command: str, english: bool = False) -> list[str]:
    try:
        result = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, encoding="utf-8", errors="replace",
                                env={**os.environ, "LC_ALL": "C"} if english else None,
                                timeout=2, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return []
    # GNU Screen uses nonzero exit codes to describe existing sockets.
    return result.stdout.split("\n")


def tmux_sockets() -> list[Path]:
    directory = Path(os.environ.get("TMUX_TMPDIR") or "/tmp") / f"tmux-{os.getuid()}"
    try:
        info = directory.lstat()
        if info.st_uid != os.getuid() or not stat.S_ISDIR(info.st_mode) or info.st_mode & 0o022:
            return []
        entries = sorted(directory.iterdir())
    except OSError:
        return []
    sockets = []
    for path in entries:
        try:
            info = path.lstat()
        except OSError:
            continue
        if info.st_uid == os.getuid() and stat.S_ISSOCK(info.st_mode):
            sockets.append(path)
    return sockets


def host_sessions() -> list[PickerItem]:
    items = []
    tmux = shutil.which("tmux")
    if tmux:
        for path in tmux_sockets():
            client = (tmux, "-f", os.devnull, "-S", str(path))
            for line in multiplexer_listing(*client, "list-sessions", "-F",
                                            "#{session_id}|#{session_attached}|#{session_name}"):
                fields = line.split("|", 2)
                if len(fields) != 3 or not re.fullmatch(r"\$[0-9]+", fields[0]) or not fields[1].isdigit():
                    continue
                target, attached, name = fields
                server = "" if path.name == "default" else f"/{path.name}"
                state = "  (open elsewhere)" if attached != "0" else ""
                items.append(PickerItem("host", f"{name}  [tmux{server}]{state}",
                                        command=(*client, "attach-session", "-E", "-t", target)))
    screen = shutil.which("screen")
    if screen:
        for line in multiplexer_listing(screen, "-ls", english=True):
            match = re.fullmatch(r"\s*([0-9]+\.[^\t\r\n]+)\t.*\((Attached|Detached|Multi)\)\s*", line)
            if match:
                target, state = match.groups()
                detail = "" if state == "Detached" else "  (open elsewhere)"
                items.append(PickerItem("host", f"{target}  [screen]{detail}", command=(screen, "-x", target)))
    return items


def picker_items(login: bool, native: list[PickerItem]) -> list[PickerItem]:
    items = []
    for session in sessions():
        name = session["name"]
        detail = f"{session['command'] or '?':<12} active {ago(session['active'])} ago"
        if session["attached"]:
            detail += "  (open elsewhere)"
        items.append(PickerItem("attach", f"{name:<16} {detail}", name))
    return [*items, *native, PickerItem("new", "+ New session"), PickerItem("shell", "$ Plain shell"),
            PickerItem("quit", "Disconnect" if login else "Quit")]


def pick(login: bool, native: list[PickerItem] | None = None, notice: str = "") -> PickerItem:
    """Select a terminal session from an authenticated user's login."""
    native = host_sessions() if native is None else native
    items = picker_items(login, native)
    selected = 0
    saved = termios.tcgetattr(0)
    tty.setraw(0)
    try:
        while True:
            selected = min(selected, len(items) - 1)
            width, height = terminal_size()
            width = max(14, width or 80)
            hints = ("↑/↓ Select · Enter Open · N New · R Refresh · X End qtty · Q Quit",
                     "Detach: Ctrl-] qtty · Ctrl-B d tmux · Ctrl-A d Screen")
            footer = [line for hint in hints for line in textwrap.wrap(hint, width=width - 4)]
            visible = max(1, (height or 24) - len(footer) - (5 if notice else 4))
            first = max(0, selected - visible + 1)
            lines = ["\x1b[H\x1b[2J\x1b[1mqtty\x1b[0m  choose a terminal session", ""]
            if notice:
                lines.append(notice)
            if len(items) == 3:
                lines.append("  \x1b[2mNo saved sessions yet.\x1b[0m")
            for index, item in enumerate(items[first:first + visible], start=first):
                label = "".join(character for character in item.label if character.isprintable())
                label = label[:width - 6]
                marker = "\x1b[7m" if index == selected else ""
                lines.append(f"  {marker} {label} \x1b[0m")
            lines += ["", *(f"\x1b[2m  {line}\x1b[0m" for line in footer)]
            os.write(1, ("\r\n".join(lines) + "\r\n").encode())
            key = read_key()
            if key in (b"\x1b[A", b"\x1bOA", b"k"):
                selected = (selected - 1) % len(items)
            elif key in (b"\x1b[B", b"\x1bOB", b"j", b"\t"):
                selected = (selected + 1) % len(items)
            elif key in (b"\r", b"\n"):
                item = items[selected]
                if item.action == "new":
                    name = prompt_name(free_name())
                    if name is None:
                        continue
                    return PickerItem("new", item.label, name)
                return item
            elif key == b"n":
                name = prompt_name(free_name())
                if name is not None:
                    return PickerItem("new", "+ New session", name)
            elif key == b"r":
                native = host_sessions()
                items = picker_items(login, native)
                notice = ""
            elif key == b"x" and items[selected].action == "attach":
                name = items[selected].name
                os.write(1, f"\r\x1b[2KEnd session {name}? Its programs will be closed. [y/N] ".encode())
                if read_key() in (b"y", b"Y"):
                    ask({"op": "kill", "name": name})
                    time.sleep(0.2)
                    items = picker_items(login, native)
            elif key in (b"q", b"\x03", b"\x04", b"\x1b"):
                return items[-1]
    finally:
        termios.tcsetattr(0, termios.TCSADRAIN, saved)
        os.write(1, b"\x1b[H\x1b[2J")


def exec_shell() -> None:
    shell = os.environ.get("SHELL") or "/bin/sh"
    os.execv(shell, ["-" + os.path.basename(shell)])


def run_picker(login: bool, first: str | None = None, fork: str | None = None) -> int:
    """Attach to FIRST if it exists, then keep offering the picker."""
    existing = sessions()
    native = None
    if fork:
        # A fork is a new session in the directory the parent session is using.
        parent = next((item for item in existing if item["name"] == fork), None)
        if attach(free_name(), create=True, cwd=(parent or {}).get("cwd")) == "exited" and not sessions():
            return 0
    elif first and any(item["name"] == first for item in existing):
        attach(first)
    elif login and not existing:
        native = host_sessions()
        if not native and attach(free_name(), create=True) == "exited" and not sessions():
            return 0
    notice = ""
    while True:
        item = pick(login, native, notice)
        native = None
        notice = ""
        if item.action == "shell":
            exec_shell()
        if item.action == "quit":
            return 0
        if item.action == "host":
            try:
                failed = subprocess.run(item.command, check=False).returncode != 0
            except OSError:
                failed = True
            if failed:
                notice = "  Could not open the selected host session."
            continue
        reason = attach(item.name, create=item.action == "new")
        if reason == "exited" and login and not sessions() and not host_sessions():
            return 0


def print_sessions() -> int:
    listing = sessions()
    if not listing:
        print("No qtty sessions. Start one with: qtty new [NAME]")
    for item in listing:
        state = "open elsewhere" if item["attached"] else "detached"
        print(f"{item['name']:<16} {item['command'] or '?':<12} active {ago(item['active'])} ago  {state}")
    return 0


def workspace_request() -> int:
    from cloudflared_quick_tunnel_qr import relay_qr_text
    from cloudflared_quick_tunnel_vault import request as vault_request

    try:
        data = json.loads(sys.stdin.buffer.read(16385))
        op = data.get("op")
        if op == "sessions":
            result = {"items": [asdict(item) for item in picker_items(False, host_sessions())], "name": free_name()}
        elif op == "qr":
            result = relay_qr_text(data["key"])
        elif op == "vault":
            result = vault_request(data)
        else:
            raise ValueError("Unknown qtty workspace request")
        print(json.dumps({"ok": True, "value": result}))
    except (OSError, TypeError, KeyError, AttributeError, ValueError) as problem:
        message = str(problem) if isinstance(problem, ValueError) and not isinstance(problem, json.JSONDecodeError) else "Qtty could not complete the request"
        print(json.dumps({"ok": False, "error": message}))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(prog="qtty", description=__doc__.splitlines()[0])
    parser.add_argument("--sessions", action="store_true", help="list sessions (same as qtty ls)")
    commands = parser.add_subparsers(dest="command")
    commands.add_parser("ls", help="list sessions")
    cwd = commands.add_parser("cwd", help="show the current directory for a session as JSON")
    cwd.add_argument("name")
    new = commands.add_parser("new", help="start a session and attach to it")
    new.add_argument("name", nargs="?")
    attach_cmd = commands.add_parser("attach", aliases=["a"], help="attach to a session")
    attach_cmd.add_argument("name")
    kill = commands.add_parser("kill", help="end a session and its programs")
    kill.add_argument("name")
    login = commands.add_parser("login", help="browser terminal entry point")
    login.add_argument("name", nargs="?")
    login.add_argument("--fork", metavar="NAME", help="start a new session in NAME's directory")
    commands.add_parser("serve", help=argparse.SUPPRESS)
    commands.add_parser("workspace-request", help=argparse.SUPPRESS)
    commands.add_parser("workspace-capture", help=argparse.SUPPRESS)
    commands.add_parser("workspace-port", help=argparse.SUPPRESS)
    commands.add_parser("shell", help=argparse.SUPPRESS)
    args = parser.parse_args()
    for value in (getattr(args, "name", None), getattr(args, "fork", None)):
        if value is not None and not NAME_RE.fullmatch(value):
            parser.error("session names use letters, digits, '.', '_' and '-' (up to 32)")
    if args.sessions or args.command == "ls":
        return print_sessions()
    if args.command == "cwd":
        directory = next((item.get("cwd") for item in sessions() if item["name"] == args.name), None)
        if directory is None:
            return 1
        print(json.dumps(directory))
        return 0
    if args.command == "serve":
        asyncio.run(serve())
        return 0
    if args.command == "workspace-request":
        return workspace_request()
    if args.command == "workspace-capture":
        from cloudflared_quick_tunnel_vault import capture

        try:
            print(json.dumps({"ok": True, "value": capture()}))
        except (OSError, EOFError, KeyboardInterrupt, ValueError) as error:
            print(json.dumps({"ok": False, "error": str(error) or "Canceled"}))
        return 0
    if args.command == "workspace-port":
        try:
            print("Local TCP port [22]: ", end="", file=sys.stderr, flush=True)
            with open("/dev/tty", encoding="utf-8") as tty:
                line = tty.readline()
            if not line:
                raise ValueError
            port = int(line.strip() or "22")
            if not 1 <= port <= 65535:
                raise ValueError
            print(json.dumps({"ok": True, "value": port}))
        except (OSError, KeyboardInterrupt, ValueError):
            print(json.dumps({"ok": False, "error": "Enter a port from 1 to 65535."}))
        return 0
    if args.command == "shell":
        exec_shell()
    if args.command == "kill":
        known = any(item["name"] == args.name for item in sessions())
        if not known:
            print(f"qtty: no session named {args.name}", file=sys.stderr)
            return 1
        return 0 if ask({"op": "kill", "name": args.name}).get("ok") else 1
    if args.command == "new":
        return 0 if attach(args.name or free_name(), create=True) != "missing" else 1
    if args.command in ("attach", "a"):
        return 0 if attach(args.name) != "missing" else 1
    if not os.isatty(0):
        return print_sessions()
    workspace = _program.parent.parent / "libexec/wssh-ui"
    if args.command is None and os.isatty(1) and os.access(workspace, os.X_OK):
        os.execv(workspace, [str(workspace), "--qtty-workspace", str(_program)])
    return run_picker(login=args.command == "login", first=getattr(args, "name", None),
                      fork=getattr(args, "fork", None))


if __name__ == "__main__":
    raise SystemExit(main())
