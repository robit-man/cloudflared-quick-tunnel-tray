"""User-session tray for macOS and Windows."""

from __future__ import annotations

import base64
import os
import plistlib
import re
import secrets
import socket
import subprocess
import sys
import threading
import webbrowser
from dataclasses import replace
from pathlib import Path

from cloudflared_quick_tunnel_qr import relay_qr_png
from cloudflared_quick_tunnel_relay import encode_relay_key
from cloudflared_quick_tunnel_relay_settings import RelaySettings

SITE = "https://tty.pointblankllc.com/"
RELAY_LINK = re.compile(r"https://tty\.pointblankllc\.com/#tty=v3\.([a-f0-9]{64})\.([A-Za-z0-9_-]{43})")
ENDPOINT = re.compile(r"https://([a-z0-9-]+\.trycloudflare\.com)\b", re.IGNORECASE)
BUNDLE = Path(getattr(sys, "_MEIPASS", Path(__file__).parent))
WINDOWS = sys.platform == "win32"
PROCESS_FLAGS = subprocess.CREATE_NO_WINDOW if WINDOWS else 0
CLOUDFLARED = BUNDLE / ("cloudflared.exe" if WINDOWS else "cloudflared")
WSL = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "wsl.exe"
LOGIN_LABEL = "com.robitman.quicktunneltray"


def desktop_launcher() -> list[str]:
    return [sys.executable] if getattr(sys, "frozen", False) else [sys.executable, __file__]


def settings_path() -> Path:
    base = Path(os.environ["LOCALAPPDATA"]) if WINDOWS else Path.home() / "Library/Application Support"
    return base / "Cloudflare Quick Tunnel Tray" / "relay-settings.json"


def register_login(enabled: bool) -> None:
    command = [*desktop_launcher(), "--login"]
    if WINDOWS:
        import winreg

        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run") as key:
            if enabled:
                winreg.SetValueEx(key, "CloudflareQuickTunnelTray", 0, winreg.REG_SZ, subprocess.list2cmdline(command))
            else:
                try:
                    winreg.DeleteValue(key, "CloudflareQuickTunnelTray")
                except FileNotFoundError:
                    pass
    elif sys.platform == "darwin":
        agent = Path.home() / "Library/LaunchAgents" / f"{LOGIN_LABEL}.plist"
        if not enabled:
            agent.unlink(missing_ok=True)
            return
        payload = plistlib.dumps({"Label": LOGIN_LABEL, "ProgramArguments": command, "RunAtLoad": True})
        if not agent.exists() or agent.read_bytes() != payload:
            agent.parent.mkdir(parents=True, exist_ok=True)
            staged = agent.with_suffix(".tmp")
            staged.write_bytes(payload)
            staged.replace(agent)


def lock_instance(path: Path):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    lock = path.with_suffix(".lock").open("a+b")
    try:
        if WINDOWS:
            import msvcrt

            lock.seek(0)
            msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl

            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        lock.close()
        return None
    return lock


def read_qr_key() -> str:
    if sys.stdin is not None:
        return sys.stdin.buffer.read(65).decode("ascii")
    if not WINDOWS:
        return ""

    # A Windows PyInstaller GUI executable has no Python stdin object even with a redirected pipe.
    import ctypes
    import msvcrt
    from ctypes import wintypes

    get_standard_handle = ctypes.windll.kernel32.GetStdHandle
    get_standard_handle.argtypes = [wintypes.DWORD]
    get_standard_handle.restype = wintypes.HANDLE
    handle = get_standard_handle(-10)  # STD_INPUT_HANDLE
    if not handle or handle == ctypes.c_void_p(-1).value:
        return ""
    with os.fdopen(msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY), "rb") as source:
        return source.read(65).decode("ascii")


def show_qr_window(*, self_test: bool = False) -> int:
    import tkinter as tk

    try:
        png = relay_qr_png(read_qr_key())
    except (ValueError, OSError):
        return 2
    if self_test:
        tk.Tcl()  # Verify the frozen child can read its pipe and load Tcl.
        return 0

    window = tk.Tk()
    window.title("Relay key QR")
    window.resizable(False, False)
    window.attributes("-topmost", True)
    image = tk.PhotoImage(data=base64.b64encode(png).decode("ascii"))
    tk.Label(window, text="Open TTY and select Scan QR.").pack(padx=14, pady=(14, 8))
    tk.Label(window, image=image).pack(padx=14)
    tk.Button(window, text="Close", command=window.destroy).pack(pady=14)
    window.bind("<Escape>", lambda _event: window.destroy())
    window.mainloop()
    return 0


def browser_command(*, relay: bool = False, cycle: bool = False) -> list[str]:
    mode = ["--relay-desktop", *(["--cycle"] if cycle else [])] if relay else ["--desktop", str(CLOUDFLARED)]
    if not WINDOWS:
        return [*desktop_launcher(), *mode]

    # The gateway runs in the default WSL distribution. This keeps
    # the gateway bound to its own loopback on every WSL networking mode.
    try:
        directory = subprocess.check_output(
            [str(WSL), "--exec", "wslpath", "-a", str(BUNDLE / "wsl")],
            stderr=subprocess.DEVNULL, creationflags=PROCESS_FLAGS, timeout=15,
        ).decode("utf-8").strip()
    except (OSError, subprocess.SubprocessError, UnicodeError) as exc:
        raise RuntimeError("Install WSL 2 and initialize a Linux distribution to start Browser Terminal.") from exc
    return [
        str(WSL), "--exec", "/usr/bin/python3", "-I",
        f"{directory}/cloudflared_quick_tunnel_gateway.py",
        *(mode if relay else ["--desktop", f"{directory}/cloudflared"]),
    ]


def stop_process(process: subprocess.Popen) -> None:
    if process.stdin is not None:
        process.stdin.close()  # The gateway supervises cloudflared until EOF.
    elif process.poll() is None:
        process.terminate()
    try:
        process.wait(timeout=8)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


class Tray:
    def __init__(self, icon, preferences: Path, settings: RelaySettings) -> None:
        self.icon = icon
        self.lock = threading.Lock()
        self.process = None
        self.qr_process = None
        self.endpoint = ""
        self.link = ""
        self.relay_key = ""
        self.busy = False
        self.preferences = preferences
        self.settings = settings

    def save_settings(self, settings: RelaySettings) -> None:
        if self.settings != settings:
            settings.write(self.preferences)
            self.settings = settings

    def remember_running(self, running: bool) -> None:
        try:
            self.save_settings(replace(self.settings, running=running))
        except OSError:
            self.update("Could not save Relay state")

    def toggle_setting(self, key: str) -> None:
        with self.lock:
            settings = replace(self.settings, **{key: not getattr(self.settings, key)})
            try:
                if key == "start_at_boot":
                    register_login(settings.start_at_boot)
                self.save_settings(settings)
            except OSError:
                self.update("Could not save Relay settings")
                return
            self.icon.update_menu()

    def update(self, title: str) -> None:
        self.icon.title = title
        self.icon.update_menu()

    def start(self, browser: bool, *, relay: bool = False, cycle: bool = False) -> None:
        if self.busy:
            return
        self.busy = True
        self.update("Connecting the terminal relay…" if relay else "Starting Quick Tunnel…")
        threading.Thread(target=self.run, args=(browser, relay, cycle), daemon=True).start()

    def run(self, browser: bool, relay: bool, cycle: bool) -> None:
        with self.lock:
            self.stop_locked()
            if not relay:
                self.remember_running(False)
            token = secrets.token_urlsafe(32) if browser and not relay else ""
            ready = threading.Event()
            try:
                if browser:
                    command = browser_command(relay=relay, cycle=cycle)
                else:
                    try:
                        with socket.create_connection(("127.0.0.1", 22), timeout=1):
                            pass
                    except OSError:
                        raise RuntimeError("Start a local SSH server on port 22 first.") from None
                    command = [str(CLOUDFLARED), "tunnel", "--config", os.devnull, "--no-autoupdate",
                               "--metrics", "localhost:0", "--url", "ssh://127.0.0.1:22"]
                process = subprocess.Popen(
                    command, stdin=subprocess.PIPE if browser else subprocess.DEVNULL,
                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, creationflags=PROCESS_FLAGS,
                )
                self.process = process
                if process.stdin and token:
                    process.stdin.write(token.encode("ascii") + b"\n")
                    process.stdin.flush()
                threading.Thread(target=self.read, args=(process, token, ready), daemon=True).start()
            except (OSError, RuntimeError) as exc:
                self.stop_locked()
                self.busy = False
                self.update(str(exc) if isinstance(exc, RuntimeError) else "Could not start Quick Tunnel")
                return
        if not ready.wait(45):
            with self.lock:
                if self.process is process:
                    self.stop_locked()
                    self.busy = False
                    self.update("Terminal relay did not register in time" if relay else "Quick Tunnel did not register in time")

    def read(self, process, token: str, ready: threading.Event) -> None:
        endpoint = ""
        registered = False
        detail = ""
        with process.stdout:
            for raw_line in process.stdout:
                line = raw_line.decode("utf-8", errors="replace")
                relay = RELAY_LINK.fullmatch(line.strip())
                if relay and not ready.is_set():
                    with self.lock:
                        if self.process is not process:
                            return
                        self.endpoint = relay[1]
                        self.link = relay[0]
                        self.relay_key = encode_relay_key(relay[2])
                        self.remember_running(True)
                        self.busy = False
                        ready.set()
                        self.update("Relay terminal " + self.endpoint[:8])
                match = ENDPOINT.search(line)
                if match:
                    endpoint = match.group(1).lower()
                registered |= "Registered tunnel connection" in line
                if "No local SSH server" in line:
                    detail = "Start a local SSH server on port 22 first"
                if "No module named" in line and WINDOWS:
                    detail = "Install python3-cryptography and python3-websockets in WSL"
                if endpoint and registered and not ready.is_set():
                    with self.lock:
                        if self.process is not process:
                            return
                        self.endpoint = endpoint
                        self.link = f"https://{endpoint}/#tty=v2.{token}" if token else ""
                        self.busy = False
                        ready.set()
                        self.update(endpoint)
        process.wait()
        ready.set()
        with self.lock:
            if self.process is process:
                self.stop_locked()
                self.busy = False
                self.update(detail or "Quick Tunnel closed")

    def stop_locked(self) -> None:
        qr, self.qr_process = self.qr_process, None
        if qr is not None and qr.poll() is None:
            qr.terminate()
            try:
                qr.wait(timeout=1)
            except subprocess.TimeoutExpired:
                qr.kill()
                qr.wait()
        process, self.process = self.process, None
        self.endpoint = self.link = self.relay_key = ""
        if process is not None:
            stop_process(process)

    def show_relay_qr(self) -> None:
        with self.lock:
            if self.busy or not self.relay_key or (self.qr_process and self.qr_process.poll() is None):
                return
            try:
                qr = subprocess.Popen([*desktop_launcher(), "--show-relay-qr"], stdin=subprocess.PIPE,
                                      creationflags=PROCESS_FLAGS)
                self.qr_process = qr
                with qr.stdin as pipe:
                    pipe.write(self.relay_key.encode("ascii"))
            except OSError:
                self.update("Could not show the Relay key QR")

    def stop(self) -> None:
        with self.lock:
            self.stop_locked()
            self.remember_running(False)
            self.busy = False
            self.update("Quick Tunnel stopped")

    def quit(self) -> None:
        with self.lock:
            self.stop_locked()
        self.icon.stop()


def main() -> int:
    if not WINDOWS and "TTY_ASKPASS_SOCKET" in os.environ:
        from cloudflared_quick_tunnel_askpass import main as askpass

        return askpass()
    if sys.argv[1:2] == ["--tty-desktop"] and not WINDOWS:
        from cloudflared_quick_tunnel_screen import main as desktop_setup

        desktop_setup(sys.argv[2:])
        return 0
    if sys.argv[1:] in (["--show-relay-qr"], ["--test-relay-qr"]):
        return show_qr_window(self_test=sys.argv[1] == "--test-relay-qr")
    if sys.argv[1:2] in (["--desktop"], ["--relay-desktop"]) and not WINDOWS:
        from cloudflared_quick_tunnel_gateway import main as gateway_main

        return gateway_main()

    if sys.argv[1:] == ["--self-test"]:
        subprocess.run([*desktop_launcher(), "--test-relay-qr"], input=b"0" * 64,
                       creationflags=PROCESS_FLAGS, check=True, timeout=10)
        if WINDOWS:
            assert (BUNDLE / "wsl" / "cloudflared_quick_tunnel_relay.py").is_file()
            assert (BUNDLE / "wsl" / "cloudflared_quick_tunnel_files.py").is_file()
            assert (BUNDLE / "wsl" / "cloudflared_quick_tunnel_display.py").is_file()
            assert (BUNDLE / "wsl" / "cloudflared_quick_tunnel_guac.py").is_file()
            assert (BUNDLE / "wsl" / "cloudflared_quick_tunnel_desktop_session.py").is_file()
            assert (BUNDLE / "wsl" / "cloudflared_quick_tunnel_wayland.py").is_file()
            assert (BUNDLE / "wsl" / "cloudflared_quick_tunnel_askpass.py").is_file()
        else:
            from cloudflared_quick_tunnel_gateway import publish_relay, respond
            from cloudflared_quick_tunnel_screen import main as desktop_provider

            assert callable(respond) and callable(publish_relay)
            assert callable(desktop_provider)
            assert browser_command(relay=True)[-1] == "--relay-desktop"
        return subprocess.call([str(CLOUDFLARED), "--version"], creationflags=PROCESS_FLAGS)

    preferences = settings_path()
    instance = lock_instance(preferences)
    if instance is None:
        return 0
    with instance:
        return run_tray(preferences)


def run_tray(preferences: Path) -> int:
    import pyperclip
    import pystray
    from PIL import Image, ImageDraw

    try:
        saved = RelaySettings.read(preferences)
        settings = (saved or RelaySettings()).for_desktop_start(
            login=sys.argv[1:] == ["--login"], updated=sys.argv[1:] == ["--after-update"],
        )
        if settings != saved:
            settings.write(preferences)
    except (OSError, ValueError):
        return 1

    startup_message = "Quick Tunnel stopped"
    try:
        register_login(settings.start_at_boot)
    except OSError:
        startup_message = "Could not register tray at sign-in"

    image = Image.new("RGBA", (64, 64))
    draw = ImageDraw.Draw(image)
    draw.rounded_rectangle((3, 8, 61, 56), radius=8, fill=(24, 26, 28, 255), outline="white", width=3)
    draw.line([(15, 22), (25, 31), (15, 40)], fill="white", width=4)
    draw.line([(31, 40), (48, 40)], fill="white", width=4)
    icon = pystray.Icon("cloudflared-quick-tunnel-tray", image, startup_message)
    tray = Tray(icon, preferences, settings)
    item = pystray.MenuItem
    icon.menu = pystray.Menu(
        item(lambda _: icon.title, lambda: None, enabled=False),
        pystray.Menu.SEPARATOR,
        item("Start / cycle browser terminal", lambda: tray.start(True), enabled=lambda _: not tray.busy),
        item("Start Relay terminal", lambda: tray.start(True, relay=True), enabled=lambda _: not tray.busy),
        item("Cycle Relay address", lambda: tray.start(True, relay=True, cycle=True), enabled=lambda _: not tray.busy),
        item("Start / cycle SSH tunnel (port 22)", lambda: tray.start(False), enabled=lambda _: not tray.busy),
        item("Copy browser terminal link", lambda: pyperclip.copy(tray.link), enabled=lambda _: bool(tray.link)),
        item(lambda _: "Copy Relay key" if tray.relay_key else "Copy endpoint",
             lambda: pyperclip.copy(tray.relay_key or tray.endpoint), enabled=lambda _: bool(tray.endpoint)),
        item("Show QR", tray.show_relay_qr, enabled=lambda _: bool(tray.relay_key) and not tray.busy),
        item("Open TTY", lambda: webbrowser.open(SITE)),
        item("Stop tunnel", tray.stop, enabled=lambda _: bool(tray.process) or tray.busy),
        item("Settings", pystray.Menu(
            item("Start Relay terminal at system startup", lambda: tray.toggle_setting("start_at_boot"),
                 checked=lambda _: tray.settings.start_at_boot, enabled=lambda _: not tray.busy),
            item("Restart Relay terminal after updates", lambda: tray.toggle_setting("restart_after_update"),
                 checked=lambda _: tray.settings.restart_after_update, enabled=lambda _: not tray.busy),
        )),
        pystray.Menu.SEPARATOR,
        item("Quit", tray.quit),
    )
    def setup(icon) -> None:
        icon.visible = True
        if settings.running:
            tray.start(True, relay=True)

    try:
        icon.run(setup)
    finally:
        with tray.lock:
            tray.stop_locked()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
