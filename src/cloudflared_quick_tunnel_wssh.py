#!/usr/bin/python3
"""Open a TTY Relay SSH session from a local terminal."""

from __future__ import annotations

import argparse
import asyncio
import base64
import getpass
import hashlib
import http.client
import json
import os
import re
import shlex
import signal
import stat
import sys
import termios
import tty
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import unquote, urlsplit

from cryptography.exceptions import InvalidTag
from websockets.exceptions import WebSocketException
from websockets.legacy.client import connect

_program = Path(__file__).resolve()
for _directory in (_program.parent, _program.parent.parent / "libexec"):
    if (_directory / "cloudflared_quick_tunnel_noise.py").is_file():
        sys.path.insert(0, str(_directory))
        break
from cloudflared_quick_tunnel_files import WINDOW
from cloudflared_quick_tunnel_noise import MAX_PAYLOAD, SecureSocket, SecureTransportError, initiate


SITE = "tty.pointblankllc.com"
ADDRESS = re.compile(r"[a-f0-9]{64}")
USER = re.compile(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,63}")
LINK = re.compile(r"tty=v3\.([a-f0-9]{64})\.([A-Za-z0-9_-]{43})")
FINGERPRINT = re.compile(r"SHA256:[A-Za-z0-9+/]{43}")
PROTOCOL = "tty.relay.v1"
LOCATION = re.compile(rb"\x1b\](5379;qtty;|7;)([^\x07\x1b]{0,8192})(?:\x07|\x1b\\)")
QTTY_NAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,31}")
SCREEN_STYLE = re.compile(rb"\x1b\[[0-9;]*m")


def decode_endpoint(value: str) -> tuple[bytes, str | None]:
    value = value.strip()
    if ADDRESS.fullmatch(value.lower()):
        return bytes.fromhex(value), None
    fragment = urlsplit(value).fragment
    match = LINK.fullmatch(fragment)
    if match:
        address, token = match.groups()
        return base64.urlsafe_b64decode(token + "="), address
    raise ValueError("Enter a 64-character Relay key or a TTY Relay link.")


def destination_parts(value: str, login_user: str | None) -> tuple[str | None, str]:
    value = value.strip()
    if not value or ADDRESS.fullmatch(value.lower()) or value.startswith(("https://", "#tty=")):
        return login_user, value
    user, _, endpoint = value.partition("@")
    return login_user or user, endpoint


def ask_username() -> str:
    default = getpass.getuser()
    return input(f"SSH username [{default}]: ").strip() or default


def resolve(token: str) -> str:
    lookup = hashlib.sha256(("tty-relay-lookup-v1:" + token).encode("ascii")).hexdigest()
    connection = http.client.HTTPSConnection(SITE, timeout=10)
    try:
        connection.request("GET", "/v1/resolve", headers={"X-TTY-Lookup": lookup})
        reply = connection.getresponse()
        if reply.status != 200:
            raise ValueError(f"Relay lookup returned HTTP {reply.status}. Check that Relay terminal is online.")
        address = reply.read(65).decode("ascii")
    finally:
        connection.close()
    if not ADDRESS.fullmatch(address):
        raise ValueError("The Relay directory returned an invalid address.")
    return address


def terminal_size(fd: int) -> dict:
    size = os.get_terminal_size(fd)
    return {"cols": size.columns or 80, "rows": size.lines or 24}


def control(data: str | bytes) -> dict:
    if not isinstance(data, str):
        raise ValueError("Expected a terminal control message.")
    reply = json.loads(data)
    if not isinstance(reply, dict):
        raise ValueError("Invalid terminal control message.")
    if reply.get("type") in ("error", "file-error"):
        message = reply.get("message")
        if isinstance(message, str):
            message = "".join(character for character in message[:300] if character.isprintable())
        raise ValueError(message or "The remote terminal rejected the connection.")
    return reply


class TerminalLocation:
    def __init__(self):
        self.qtty = None
        self.cwd = None
        self.tail = b""

    def read(self, data: bytes):
        output = self.tail + data
        position = 0
        for match in LOCATION.finditer(output):
            position = match.end()
            value = match[2].decode("utf-8", errors="replace")
            if match[1] == b"5379;qtty;":
                self.qtty = value if QTTY_NAME.fullmatch(value) else None
                self.cwd = None
            else:
                try:
                    url = urlsplit(value)
                    cwd = unquote(url.path)
                    if url.scheme == "file" and cwd.startswith("/") and "\0" not in cwd:
                        self.cwd = cwd
                except ValueError:
                    continue
        start = output.rfind(b"\x1b]", position)
        if start >= 0 and len(output) - start <= 8200:
            self.tail = output[start:]
        else:
            self.tail = b"\x1b" if output.endswith(b"\x1b") else b""


async def forward(terminal: SecureSocket, fd: int, location: TerminalLocation | None = None,
                  sudo_user: str = "", sudo_password: str = "") -> None:
    loop = asyncio.get_running_loop()
    readable, resized, stopped = asyncio.Event(), asyncio.Event(), asyncio.Event()
    sudo_prompt = b"[sudo] password for " + sudo_user.encode() + b":" if sudo_password else b""
    tail = b""

    async def send_input():
        nonlocal tail
        while True:
            await readable.wait()
            readable.clear()
            try:
                data = os.read(fd, 16384)
            except BlockingIOError:
                # A queued readiness callback can arrive after the PTY was drained.
                continue
            if not data:
                return
            if sudo_prompt and data == b"\x07" and SCREEN_STYLE.sub(b"", tail).rstrip(b" ").endswith(sudo_prompt):
                tail = b""
                data = sudo_password.encode() + b"\n"
            else:
                tail = b""
            await terminal.send(data)

    async def send_resize():
        while True:
            await resized.wait()
            resized.clear()
            await terminal.send(json.dumps({"type": "resize", **terminal_size(fd)}))

    async def receive_output():
        nonlocal tail
        async for message in terminal:
            if isinstance(message, bytes):
                if location:
                    location.read(message)
                if sudo_prompt:
                    tail = (tail + message)[-512:]
                sys.stdout.buffer.write(message)
                sys.stdout.buffer.flush()
            elif control(message).get("type") == "closed":
                return

    settings = termios.tcgetattr(fd)
    blocking = os.get_blocking(fd)
    tasks = []
    try:
        tty.setraw(fd)
        os.set_blocking(fd, False)
        loop.add_reader(fd, readable.set)
        loop.add_signal_handler(signal.SIGWINCH, resized.set)
        loop.add_signal_handler(signal.SIGTERM, stopped.set)
        tasks = [asyncio.create_task(work) for work in
                 (send_input(), send_resize(), receive_output(), stopped.wait())]
        done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in done:
            task.result()
    finally:
        loop.remove_reader(fd)
        loop.remove_signal_handler(signal.SIGWINCH)
        loop.remove_signal_handler(signal.SIGTERM)
        os.set_blocking(fd, blocking)
        termios.tcsetattr(fd, termios.TCSADRAIN, settings)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


@asynccontextmanager
async def relay_connection(psk: bytes, address: str):
    token = base64.urlsafe_b64encode(psk).decode("ascii").rstrip("=")
    admission = hashlib.sha256(("tty-relay-admission-v1:" + token).encode("ascii")).hexdigest()
    async with connect(
        f"wss://{SITE}/v1/terminal/{address}", subprotocols=[PROTOCOL, admission], origin=f"https://{SITE}",
        compression=None, open_timeout=12, close_timeout=2, max_size=65535,
    ) as wire:
        if wire.subprotocol != PROTOCOL:
            raise ValueError("The relay did not select the TTY terminal protocol.")
        message, finish = initiate(psk)
        await wire.send(message)
        incoming, outgoing = finish(await asyncio.wait_for(wire.recv(), 10))
        yield SecureSocket(wire, incoming, outgoing)


def local_file(value: str) -> Path:
    value = value.strip()
    if not value or "\0" in value:
        raise ValueError("Choose a local file.")
    if value.startswith("file://"):
        url = urlsplit(value)
        if url.netloc not in ("", "localhost"):
            raise ValueError("Choose a local file.")
        value = unquote(url.path)
    path = Path(value).expanduser()
    if not path.exists():
        names = shlex.split(value)
        if len(names) == 1:
            path = Path(names[0]).expanduser()
    return path


async def upload_file(psk, address, ready, location, value) -> str:
    path = local_file(value)
    read_fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    with os.fdopen(read_fd, "rb") as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("Choose a regular local file.")
        async with relay_connection(psk, address) as files:
            await files.send(json.dumps({"type": "files", "v": 1, "session": ready["session"],
                                         "resume": ready["resume"], "qtty": location.qtty, "cwd": location.cwd}))
            directory = control(await asyncio.wait_for(files.recv(), 15))
            if directory.get("type") != "files-ready":
                raise ValueError("The remote pane did not open its files.")
            await files.send(json.dumps({"type": "upload", "ref": directory["cwd"],
                                         "name": path.name, "size": info.st_size}))
            kind = "upload-ready"
            remaining = info.st_size
            while True:
                reply = control(await asyncio.wait_for(files.recv(), 60))
                if reply.get("type") != kind:
                    raise ValueError("The remote file transfer was interrupted.")
                if kind == "done":
                    return path.name
                window = min(remaining, WINDOW)
                while window:
                    chunk = source.read(min(window, MAX_PAYLOAD))
                    if not chunk:
                        raise ValueError("The local file changed during upload.")
                    await files.send(chunk)
                    window -= len(chunk)
                    remaining -= len(chunk)
                kind = "upload-continue" if remaining else "done"


async def serve_uploads(path: Path, psk, address, ready, location):
    directory = path.parent.lstat()
    if not path.is_absolute() or directory.st_uid != os.getuid() or directory.st_mode & 0o077 or not stat.S_ISDIR(directory.st_mode):
        raise ValueError("The local upload socket requires a private directory.")

    async def receive(reader, writer):
        try:
            data = await asyncio.wait_for(reader.readline(), 5)
            value = json.loads(data)
            if not isinstance(value, str):
                raise ValueError("Expected a local filename.")
            response = {"name": await upload_file(psk, address, ready, location, value)}
        except (EOFError, OSError, ValueError, WebSocketException, TimeoutError, InvalidTag, SecureTransportError) as exc:
            response = {"error": str(exc) or "The upload timed out."}
        try:
            writer.write(json.dumps(response).encode() + b"\n")
            await writer.drain()
        finally:
            writer.close()

    return await asyncio.start_unix_server(receive, path, limit=16384)


async def login(user: str, psk: bytes, address: str | None, expected: str | None, upload_socket: Path | None,
                *, password=None, sudo_password="", saved=False, fingerprint_fd=None) -> None:
    token = base64.urlsafe_b64encode(psk).decode("ascii").rstrip("=")
    address = address or await asyncio.to_thread(resolve, token)
    location = TerminalLocation()
    reconnect_deadline = None
    verified = False
    loop = asyncio.get_running_loop()
    with open("/dev/tty", "rb", buffering=0) as device:
        while True:
            try:
                async with relay_connection(psk, address) as terminal:
                    fd = device.fileno()
                    ready, password, expected = await authenticate(terminal, user, fd, expected, password,
                                                                    location.qtty, bool(upload_socket), saved=saved)
                    if not verified and fingerprint_fd is not None:
                        os.write(fingerprint_fd, expected.encode())
                    verified = True
                    reconnect_deadline = None
                    if sudo_password:
                        print("Ctrl+G fills the saved remote password at this user's sudo prompt.", file=sys.stderr)
                    await attach_terminal(terminal, fd, psk, address, ready, location, upload_socket, user, sudo_password)
                    return
            except (WebSocketException, OSError, TimeoutError):
                if not verified:
                    raise
                if reconnect_deadline is None:
                    reconnect_deadline = loop.time() + 180
                    print("\r\nwssh: Reconnecting to the host…", file=sys.stderr)
                if loop.time() >= reconnect_deadline:
                    raise
                await asyncio.sleep(2)


async def authenticate(terminal, user, fd, expected, password, name, resumable, saved=False):
    hello = {"type": "hello", "v": 1, "auth": "password", "user": user, **terminal_size(fd)}
    if resumable:
        hello["resume"] = True
    if expected:
        hello["hostKey"] = expected
    if name:
        hello["attach"] = name
    await terminal.send(json.dumps(hello))
    prompt = control(await asyncio.wait_for(terminal.recv(), 15))
    host_key, challenge = prompt.get("hostKey"), prompt.get("challenge")
    if (prompt.get("type") != "ssh-password" or not isinstance(host_key, str)
            or not FINGERPRINT.fullmatch(host_key) or not isinstance(challenge, str)):
        raise ValueError("The remote machine did not offer an SSH password login.")
    if expected and host_key != expected:
        raise ValueError("The remote SSH fingerprint does not match.")
    if saved and not expected:
        if input(f"Trust SSH fingerprint {host_key} for {user}? [y/N] ").strip().lower() != "y":
            raise ValueError("SSH fingerprint was not accepted.")
    if password is None:
        password = getpass.getpass(f"{user} SSH password ({host_key}): ")
    await terminal.send(json.dumps({"type": "ssh-password", "challenge": challenge, "password": password}))
    ready = control(await asyncio.wait_for(terminal.recv(), 15))
    if ready.get("type") != "ready" or ready.get("auth") != "password" or ready.get("hostKey") != host_key:
        raise ValueError("The remote terminal did not confirm SSH authentication.")
    return ready, password, host_key


async def attach_terminal(terminal, fd, psk, address, ready, location, upload_socket, sudo_user="", sudo_password=""):
    if upload_socket and ready.get("files") and ready.get("session") and ready.get("resume"):
        listener = await serve_uploads(upload_socket, psk, address, ready, location)
        try:
            async with listener:
                await forward(terminal, fd, location, sudo_user, sudo_password)
        finally:
            upload_socket.unlink(missing_ok=True)
    else:
        await forward(terminal, fd, location, sudo_user, sudo_password)


def read_credentials(fd: int) -> dict:
    from cloudflared_quick_tunnel_vault import validate

    if fd < 3:
        raise ValueError("Saved credentials require a dedicated file descriptor.")
    with os.fdopen(fd, "rb") as source:
        payload = source.read(8193)
    if len(payload) > 8192:
        raise ValueError("Saved credential data is too large.")
    try:
        return validate(json.loads(payload))
    except (UnicodeError, json.JSONDecodeError):
        raise ValueError("Invalid saved credential data.") from None


def main() -> int:
    parser = argparse.ArgumentParser(prog="wssh", description=__doc__)
    parser.add_argument("destination", nargs="?", help="Relay key or link, SSH username, or user@Relay-key")
    parser.add_argument("-l", "--login", metavar="USER", help="SSH username")
    parser.add_argument("--host-key", help="expected OpenSSH SHA256 fingerprint")
    parser.add_argument("--raw", action="store_true", help="use the current terminal without tabs or splits")
    parser.add_argument("--upload-socket", type=Path, help=argparse.SUPPRESS)
    parser.add_argument("--credentials-fd", type=int, help=argparse.SUPPRESS)
    parser.add_argument("--fingerprint-fd", type=int, help=argparse.SUPPRESS)
    args = parser.parse_args()
    user, endpoint = destination_parts(args.destination or "", args.login)
    if user is not None and not USER.fullmatch(user):
        parser.error("enter a valid SSH username")
    if args.host_key and not FINGERPRINT.fullmatch(args.host_key):
        parser.error("--host-key requires an OpenSSH SHA256 fingerprint")
    try:
        if not sys.stdin.isatty():
            raise ValueError("Open wssh from an interactive terminal.")
        if args.credentials_fd is not None:
            if not args.raw or (args.fingerprint_fd is not None and
                                (args.fingerprint_fd < 3 or args.fingerprint_fd == args.credentials_fd)):
                raise ValueError("Invalid saved credential file descriptors.")
            profile = read_credentials(args.credentials_fd)
            psk, address = decode_endpoint(profile["endpoint"])
            asyncio.run(login(profile["user"], psk, address, profile["host_key"] or None, args.upload_socket,
                              password=profile["password"] or None, sudo_password=profile["sudo_password"],
                              saved=True, fingerprint_fd=args.fingerprint_fd))
            return 0
        workspace = _program.parent.parent / "libexec/wssh-ui"
        if not args.raw and not args.host_key and os.access(workspace, os.X_OK):
            os.execv(workspace, [str(workspace), str(_program), args.destination or "", user or ""])
        user = user or ask_username()
        if not USER.fullmatch(user):
            raise ValueError("Enter a valid SSH username.")
        psk, address = decode_endpoint(endpoint or getpass.getpass("TTY Relay key or link: "))
        asyncio.run(login(user, psk, address, args.host_key, args.upload_socket))
    except KeyboardInterrupt:
        return 130
    except (InvalidTag, SecureTransportError):
        print("wssh: Could not authenticate the encrypted TTY connection.", file=sys.stderr)
        return 1
    except (OSError, ValueError, WebSocketException, TimeoutError, EOFError, http.client.HTTPException) as exc:
        print(f"wssh: {exc or 'Connection timed out.'}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
