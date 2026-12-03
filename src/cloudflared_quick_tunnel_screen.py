#!/usr/bin/python3
"""Enroll a desktop provider for the desktop channel of a signed-in TTY."""

from __future__ import annotations

import argparse
import asyncio
import base64
import getpass
import ipaddress
import io
import json
import os
import re
import select
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

# The package installs this command in bin and its provider module in libexec.
module_dir = Path(__file__).resolve().parent
sys.path.insert(0, str(module_dir))
sys.path.append(str(module_dir.parent / "libexec"))
from cloudflared_quick_tunnel_guac import (  # noqa: E402
    CLIPBOARD_CHUNK, CLIPBOARD_LIMIT, ProviderError, check_clipboard, clipboard_chunk,
    rdp_cert_fingerprint, serve as guac_serve,
)
from cloudflared_quick_tunnel_desktop_session import DesktopSessionError, check_session, discover  # noqa: E402
from cloudflared_quick_tunnel_wayland import WaylandError, WaylandScreen  # noqa: E402
from cloudflared_quick_tunnel_audio import AUDIO_MESSAGES, DesktopAudio  # noqa: E402

MAX_FRAME = 4 * 1024 * 1024
MAX_PIXELS = 4096 * 4096
TILE_SIZE = 96
ATLAS_COLUMNS = 8
MAX_DIRTY_TILES = 64
KEYS = {
    "ArrowLeft": "Left", "ArrowRight": "Right", "ArrowUp": "Up", "ArrowDown": "Down",
    "Enter": "Return", "Backspace": "BackSpace", "PageUp": "Prior", "PageDown": "Next",
    "Space": "space", "Escape": "Escape", "Tab": "Tab", "Home": "Home", "End": "End",
    "Delete": "Delete", "Insert": "Insert", "CapsLock": "Caps_Lock",
    "ShiftLeft": "Shift_L", "ShiftRight": "Shift_R", "ControlLeft": "Control_L",
    "ControlRight": "Control_R", "AltLeft": "Alt_L", "AltRight": "Alt_R",
    "MetaLeft": "Super_L", "MetaRight": "Super_R",
    "Minus": "minus", "Equal": "equal", "BracketLeft": "bracketleft",
    "BracketRight": "bracketright", "Backslash": "backslash", "Semicolon": "semicolon",
    "Quote": "apostrophe", "Backquote": "grave", "Comma": "comma", "Period": "period",
    "Slash": "slash",
}


class ScreenError(Exception):
    pass


class NoEnrollment(ScreenError):
    pass


class FrameEncoder:
    """Keep one raw reference frame for the viewer's acknowledged revision."""

    def __init__(self):
        from PIL import Image, ImageChops

        self.Image, self.ImageChops = Image, ImageChops
        self.sequence = 0
        self.reset()

    def reset(self):
        self.previous = None
        self.quality = None

    @staticmethod
    def jpeg(image, quality):
        output = io.BytesIO()
        image.save(output, "JPEG", quality=quality)
        frame = output.getvalue()
        if len(frame) > MAX_FRAME:
            raise ScreenError("The encoded frame is too large.")
        return frame

    def changed_tiles(self, image):
        if self.previous is image:
            return []
        difference = self.ImageChops.difference(self.previous, image)
        bounds = difference.getbbox()
        if bounds is None:
            return []
        width, height = image.size
        columns = (width + TILE_SIZE - 1) // TILE_SIZE
        area = 0
        regions = []
        for y in range(bounds[1] // TILE_SIZE * TILE_SIZE, bounds[3], TILE_SIZE):
            for x in range(bounds[0] // TILE_SIZE * TILE_SIZE, bounds[2], TILE_SIZE):
                box = x, y, min(x + TILE_SIZE, width), min(y + TILE_SIZE, height)
                if difference.crop(box).getbbox() is None:
                    continue
                regions.append((y // TILE_SIZE * columns + x // TILE_SIZE, box))
                area += (box[2] - x) * (box[3] - y)
                if len(regions) > MAX_DIRTY_TILES or area * 100 > width * height * 45:
                    return None
        return regions

    def encode(self, image, quality, base):
        if image is None:
            return {}, b""
        compatible = self.previous is not None and self.previous.size == image.size
        revision = type(base) is int
        regions = None
        if compatible and revision and base == self.sequence:
            regions = self.changed_tiles(image)
            if regions == []:
                return {}, b""
        elif compatible and not revision and quality == self.quality:
            if self.previous is image or self.ImageChops.difference(self.previous, image).getbbox() is None:
                return {}, b""

        metadata = {}
        if revision:
            metadata = {"seq": self.sequence + 1, "base": 0, "size": image.size}
        output = image
        if regions:
            columns = min(ATLAS_COLUMNS, len(regions))
            rows = (len(regions) + columns - 1) // columns
            output = self.Image.new("RGB", (columns * TILE_SIZE, rows * TILE_SIZE))
            for index, (_, box) in enumerate(regions):
                output.paste(image.crop(box), (index % columns * TILE_SIZE, index // columns * TILE_SIZE))
            metadata.update(base=self.sequence, tiles=[tile for tile, _ in regions])
        frame = self.jpeg(output, quality)
        self.sequence += 1
        self.previous, self.quality = image, quality
        return metadata, frame


def key_name(code: str) -> str | None:
    if re.fullmatch(r"Key[A-Z]|Digit[0-9]", code):
        return code[-1].lower()
    if re.fullmatch(r"F(?:[1-9]|1[0-9]|2[0-4])", code):
        return code
    return KEYS.get(code)


def setting_file() -> Path:
    # The graphical session and sshd may have different XDG_CONFIG_HOME values.
    return Path.home() / ".config/pointblank-tty/desktop.json"


def disabled_file() -> Path:
    return setting_file().with_name("desktop.disabled")


def legacy_setting() -> Path | None:
    configured = Path(os.environ.get("XDG_CONFIG_HOME", ""))
    return configured / "pointblank-tty/desktop.json" if configured.is_absolute() else None


def valid_port(value) -> bool:
    return type(value) is int and 1 <= value <= 65535


def valid_server(value) -> bool:
    if not isinstance(value, str):
        return False
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    return not address.is_unspecified and not address.is_multicast


def read_setting() -> dict:
    if disabled_file().exists():
        raise ScreenError("Desktop sharing is disabled for this host account.")
    try:
        target = setting_file()
        if not target.exists() and legacy_setting() is not None:
            target = legacy_setting()
        if target.stat().st_mode & 0o077:
            raise ScreenError("Set the desktop enrollment file to mode 600.")
        value = json.loads(target.read_bytes())
        backend = value.get("backend", "x11")
        if backend in ("rdp", "vnc"):
            if not valid_port(value.get("port")) or not valid_port(value.get("guacd")) or not valid_server(value.get("host")):
                raise ValueError
            if backend == "vnc" and not ipaddress.ip_address(value["host"]).is_loopback:
                raise ValueError
            if not isinstance(value.get("password"), str):
                raise ValueError
            return value
        if not isinstance(value.get("display"), str) or not re.fullmatch(r":\d+(?:\.\d+)?", value["display"]):
            raise ValueError
        if not isinstance(value.get("authority"), str) or not Path(value["authority"]).is_absolute():
            raise ValueError
        return value
    except FileNotFoundError:
        raise NoEnrollment("No desktop provider has been enrolled.") from None
    except (OSError, ValueError, AttributeError):
        raise ScreenError("The saved desktop enrollment could not be read. Re-enroll the host desktop.") from None


def resolve_setting() -> dict:
    try:
        return read_setting()
    except NoEnrollment:
        return discover()


class Screen:
    def __init__(self, settings: dict) -> None:
        try:
            from PIL import Image
            from Xlib import X, XK, display, error
            from Xlib.ext import composite, xtest
        except ImportError:
            raise ScreenError("Install Python Xlib and Pillow on the host.") from None
        if "session" not in settings and os.environ.get("XDG_SESSION_TYPE") == "wayland":
            raise ScreenError("Desktop capture requires an X11 session or a virtual X11 display.")
        os.environ["XAUTHORITY"] = settings["authority"]
        try:
            self.display = display.Display(settings["display"])
        except Exception:
            raise ScreenError("Couldn't open the enrolled X11 display. Check the session and X authorization.") from None
        self.X, self.XK, self.Image, self.xtest, self.composite = X, XK, Image, xtest, composite
        self.x_error = error.XError
        self.root = self.display.screen().root
        self.settings = settings
        self.target = self.root
        self.sources = {}
        self.monitors = {}
        self.source = "desktop"
        self.pixmap = None
        self.redirected = None
        self.control = False
        self.pressed = set()
        self.pressed_codes = {}
        self.buttons = 0
        self.size = None
        self.display.set_error_handler(lambda *_: None)
        self.cursor_available = self.display.has_extension("XFIXES")
        self.can_control = self.display.has_extension("XTEST")
        if self.cursor_available:
            self.display.xfixes_query_version()

    def monitor_regions(self):
        if not self.display.has_extension("RANDR"):
            return {}
        try:
            monitors = self.root.xrandr_get_monitors(is_active=True).monitors
            return {
                "screen." + str(monitor.name): (
                    self.display.get_atom_name(monitor.name),
                    monitor.x, monitor.y, monitor.width_in_pixels, monitor.height_in_pixels,
                )
                for monitor in monitors if monitor.width_in_pixels and monitor.height_in_pixels
            }
        except (AttributeError, self.x_error):
            return {}

    def capture_bounds(self):
        geometry = self.target.get_geometry()
        if self.source.startswith("screen."):
            monitor = self.monitors.get(self.source)
            if monitor is None:
                raise ScreenError("The selected display was disconnected. Choose another source.")
            _, x, y, width, height = monitor
            left, top = max(0, x), max(0, y)
            right, bottom = min(geometry.width, x + width), min(geometry.height, y + height)
            return left, top, right - left, bottom - top
        return 0, 0, geometry.width, geometry.height

    def extensions(self) -> list[dict]:
        self.sources = {"desktop": self.root}
        choices = [{"id": "desktop", "title": "Full desktop"}]
        self.monitors = self.monitor_regions()
        for source, (name, _, _, width, height) in list(self.monitors.items())[:16]:
            self.sources[source] = self.root
            choices.append({"id": source, "title": f"Display {name[:80]} ({width} × {height})"})
        if not self.display.has_extension("Composite"):
            return choices
        self.display.composite_query_version()
        clients = self.root.get_full_property(self.display.intern_atom("_NET_CLIENT_LIST"), 0)
        windows = [self.display.create_resource_object("window", int(w)) for w in clients.value] if clients else (
            self.root.query_tree().children
        )
        for window in windows:
            try:
                if window.get_attributes().map_state != self.X.IsViewable:
                    continue
                title = window.get_full_property(self.display.intern_atom("_NET_WM_NAME"), 0)
                name = bytes(title.value).decode(errors="replace") if title else window.get_wm_name()
                if not isinstance(name, str) or not name.strip():
                    continue
                self.sources[str(window.id)] = window
                choices.append({"id": str(window.id), "title": name[:160]})
                if len(choices) == 32:
                    break
            except Exception:
                continue  # Applications can close while the list is being read.
        return choices

    def release(self) -> None:
        for key in self.pressed:
            self.xtest.fake_input(self.display, self.X.KeyRelease, key)
        self.pressed.clear()
        self.pressed_codes.clear()
        for bit, button in ((1, 1), (2, 3), (4, 2)):
            if self.buttons & bit:
                self.xtest.fake_input(self.display, self.X.ButtonRelease, button)
        self.buttons = 0
        self.display.flush()

    def clear_pixmap(self) -> None:
        if self.pixmap is not None:
            self.pixmap.free()
            self.pixmap = None
        if self.redirected is not None:
            self.redirected.composite_unredirect_window(self.composite.RedirectAutomatic)
            self.redirected = None

    def select(self, source: str) -> None:
        window = self.sources.get(source)
        if window is None:
            raise ScreenError("Choose a display or window from the current list.")
        self.release()
        self.clear_pixmap()
        self.target = window
        self.source = source
        self.size = None

    def capture(self, width: int):
        x, y, width_px, height_px = self.capture_bounds()
        size = width_px, height_px
        if min(size) < 1 or size[0] * size[1] > MAX_PIXELS:
            raise ScreenError("The selected screen is too large to capture.")
        drawable = self.target
        if self.target != self.root:
            if self.target.get_attributes().map_state != self.X.IsViewable:
                self.clear_pixmap()
                raise ScreenError("Restore the selected window to keep sharing it.")
            if self.size != size or self.pixmap is None:
                self.clear_pixmap()
                self.target.composite_redirect_window(self.composite.RedirectAutomatic)
                self.redirected = self.target
                self.pixmap = self.target.composite_name_window_pixmap()
                self.display.sync()
            drawable = self.pixmap
        self.size = size
        raw = drawable.get_image(x, y, *size, self.X.ZPixmap, 0xFFFFFFFF)
        if not raw or len(raw.data) != size[0] * size[1] * 4:
            raise ScreenError("The X11 display must use 32-bit pixel storage.")
        image = self.Image.frombytes("RGB", size, raw.data, "raw", "BGRX")
        if self.cursor_available:
            self.draw_cursor(image, x, y)
        image.thumbnail((width, width), self.Image.Resampling.BILINEAR)
        return image

    def draw_cursor(self, image, x, y) -> None:
        try:
            cursor = self.display.xfixes_get_cursor_image(self.root)
            if not 0 < cursor.width <= 256 or not 0 < cursor.height <= 256:
                return
            origin = self.root.translate_coords(self.target, 0, 0)
            # XFixes delivers ARGB with premultiplied opacity.
            pixel = struct.pack(f">{len(cursor.cursor_image)}I", *cursor.cursor_image)
            overlay = self.Image.frombytes("RGBA", (cursor.width, cursor.height), pixel, "raw", "ARGB")
            image.paste(overlay, (cursor.x - cursor.xhot - origin.x - x, cursor.y - cursor.yhot - origin.y - y), overlay)
        except (AttributeError, ValueError):
            pass

    def inside(self, window) -> bool:
        if self.target == self.root:
            return True
        for _ in range(32):
            if not window or not hasattr(window, "query_tree") or window == self.root:
                return False
            if window == self.target:
                return True
            window = window.query_tree().parent
        return False

    def mouse(self, message: dict) -> None:
        x, y, buttons, wheel = (message.get(k) for k in ("x", "y", "buttons", "wheel"))
        if any(type(value) not in (int, float) or not 0 <= value <= 1 for value in (x, y)):
            return
        if type(buttons) is not int or not 0 <= buttons <= 7 or type(wheel) is not int or wheel not in (-2, -1, 0, 1, 2):
            return
        try:
            left, top, width, height = self.capture_bounds()
        except ScreenError:
            self.release()
            return
        if min(width, height) < 1:
            self.release()
            return
        origin = self.root.translate_coords(self.target, 0, 0)
        px = origin.x + left + min(width - 1, int(x * width))
        py = origin.y + top + min(height - 1, int(y * height))
        self.xtest.fake_input(self.display, self.X.MotionNotify, root=self.root, x=px, y=py)
        if not self.pointer_in_target():
            self.release()
            return
        for bit, button in ((1, 1), (2, 3), (4, 2)):
            if (self.buttons ^ buttons) & bit:
                self.xtest.fake_input(self.display, self.X.ButtonPress if buttons & bit else self.X.ButtonRelease, button)
        if wheel:
            button = {-2: 6, -1: 4, 1: 5, 2: 7}[wheel]
            self.xtest.fake_input(self.display, self.X.ButtonPress, button)
            self.xtest.fake_input(self.display, self.X.ButtonRelease, button)
        self.buttons = buttons

    def pointer_in_target(self) -> bool:
        # A window manager can reparent the app under a top-level frame.
        window = self.root
        for _ in range(32):
            if window == self.target:
                return True
            child = window.query_pointer().child
            if not child:
                break
            window = child
        return False

    def key(self, message: dict) -> None:
        code, down = message.get("code"), message.get("down")
        if not isinstance(code, str) or type(down) is not bool:
            return
        if not down and code in self.pressed_codes:
            key = self.pressed_codes.pop(code)
            self.pressed.discard(key)
            self.xtest.fake_input(self.display, self.X.KeyRelease, key)
            return
        if not down or code in self.pressed_codes or not self.inside(self.display.get_input_focus().focus):
            return
        name = key_name(code)
        key = self.display.keysym_to_keycode(self.XK.string_to_keysym(name)) if name else 0
        if key:
            self.pressed.add(key)
            self.pressed_codes[code] = key
            self.xtest.fake_input(self.display, self.X.KeyPress, key)

    def set_control(self, enabled: bool) -> None:
        self.release()
        self.control = enabled and self.can_control
        if self.control and self.target != self.root:
            self.target.configure(stack_mode=self.X.Above)
            if not self.inside(self.display.get_input_focus().focus):
                self.target.set_input_focus(self.X.RevertToParent, self.X.CurrentTime)
            self.display.flush()

    def text(self, text: str) -> None:
        if not self.inside(self.display.get_input_focus().focus):
            return
        try:
            subprocess.run(
                ["xdotool", "type", "--clearmodifiers", "--delay", "0", "--", text],
                env={**os.environ, "DISPLAY": self.settings["display"]}, check=False,
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=3,
            )
        except (OSError, subprocess.TimeoutExpired):
            send({"type": "desktop-input-error", "message": "The host could not enter desktop text."})

    def flush(self) -> None:
        self.display.flush()

    def close(self) -> None:
        try:
            if self.display.has_extension("XTEST"):
                self.release()
            self.clear_pixmap()
        finally:
            self.display.close()


class DesktopClipboard:
    def __init__(self, settings, wayland):
        self.pending = None
        self.environment = os.environ.copy()
        self.read = self.write = None
        if wayland:
            display = settings.get("wayland_display")
            if display and shutil.which("wl-copy") and shutil.which("wl-paste"):
                self.environment.update(XDG_RUNTIME_DIR=settings["runtime"], WAYLAND_DISPLAY=display)
                self.read = ["wl-paste", "--no-newline", "--type", "text"]
                self.write = ["wl-copy", "--type", "text/plain;charset=utf-8"]
        elif shutil.which("xclip"):
            self.environment.update(DISPLAY=settings["display"], XAUTHORITY=settings["authority"])
            self.read = ["xclip", "-selection", "clipboard", "-out", "-target", "UTF8_STRING"]
            self.write = ["xclip", "-selection", "clipboard", "-in", "-target", "UTF8_STRING"]

    def read_text(self, check):
        deadline = time.monotonic() + 3
        with subprocess.Popen(self.read, env=self.environment, stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as process:
            try:
                data = bytearray()
                while len(data) <= CLIPBOARD_LIMIT:
                    check()
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise ValueError("Desktop clipboard did not respond.")
                    if not select.select([process.stdout], [], [], min(.25, remaining))[0]:
                        continue
                    chunk = os.read(process.stdout.fileno(), CLIPBOARD_LIMIT + 1 - len(data))
                    if not chunk:
                        break
                    data.extend(chunk)
                check_clipboard(data)
                if process.wait(timeout=max(.01, deadline - time.monotonic())) != 0:
                    raise ValueError("The desktop clipboard has no readable text.")
                return data
            finally:
                if process.poll() is None:
                    process.kill()

    def receive(self, message, check):
        identifier = message.get("id")
        if not self.read or type(identifier) is not int or not 0 < identifier <= 0xFFFFFFFF:
            return
        result = {"type": "desktop-clipboard-result", "id": identifier, "ok": False}
        try:
            check()
            if message["type"] == "desktop-clipboard-get":
                data = self.read_text(check)
                check()
                for offset in range(0, max(1, len(data)), CLIPBOARD_CHUNK):
                    send({"type": "desktop-clipboard-data", "id": identifier,
                          "data": base64.b64encode(data[offset:offset + CLIPBOARD_CHUNK]).decode(),
                          "more": offset + CLIPBOARD_CHUNK < len(data)})
                return
            more = message.get("more")
            chunk = clipboard_chunk(message.get("data"))
            if type(more) is not bool or (more and not chunk):
                raise ValueError("Invalid clipboard data.")
            if self.pending is None or self.pending[0] != identifier:
                self.pending = (identifier, bytearray())
            data = self.pending[1]
            data.extend(chunk)
            if len(data) > CLIPBOARD_LIMIT:
                raise ValueError("Clipboard text exceeds 1 MiB.")
            if more:
                return
            self.pending = None
            check_clipboard(data)
            subprocess.run(self.write, input=data, env=self.environment, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, timeout=3, check=True)
            result["ok"] = True
        except ValueError as error:
            self.pending = None
            result["message"] = str(error)
        except (OSError, subprocess.SubprocessError):
            self.pending = None
            result["message"] = "The desktop clipboard is unavailable."
        send(result)


def screen_messages(check, audio):
    pending = bytearray()
    while True:
        record = audio.record.stdout if audio.record else None
        inputs = [sys.stdin.buffer, record] if record else [sys.stdin.buffer]
        readable, _, _ = select.select(inputs, [], [], .25)
        check()
        if record in readable:
            audio.capture()
        if sys.stdin.buffer not in readable:
            continue
        chunk = sys.stdin.buffer.read1(8192)
        if not chunk:
            return
        pending.extend(chunk)
        while (end := pending.find(b"\n")) >= 0:
            if end >= 4096:
                raise ScreenError("Invalid desktop message.")
            message = json.loads(pending[:end])
            del pending[:end + 1]
            check()
            yield message
        if len(pending) >= 4096:
            raise ScreenError("Invalid desktop message.")


def run_screen(screen, settings, audio):
    automatic = "session" in settings
    wayland = isinstance(screen, WaylandScreen)
    clipboard = DesktopClipboard(settings, wayland)
    encoder = FrameEncoder()
    next_check = 0

    def check():
        nonlocal next_check
        if wayland:
            screen.dispatch()
        if disabled_file().exists():
            raise ScreenError("Desktop sharing was stopped on the host.")
        if time.monotonic() < next_check:
            return
        if automatic:
            check_session(settings)
            if wayland:
                screen.check_unlocked()
        elif read_setting() != settings:
            raise ScreenError("Desktop sharing was stopped on the host.")
        next_check = time.monotonic() + .5

    check()
    send({"type": "desktop-ready", "backend": settings.get("backend", "x11"),
          "sources": screen.extensions(), "cursor": screen.cursor_available, "control": screen.can_control,
          "keyboardTap": True,
          "clipboard": clipboard.read is not None, "tileSize": TILE_SIZE,
          "audio": audio.playback, "microphone": audio.microphone})
    for message in screen_messages(check, audio):
        kind = message["type"]
        if kind in AUDIO_MESSAGES:
            audio.receive(message)
        elif kind == "desktop-list":
            send({"type": "desktop-sources", "sources": screen.extensions()})
        elif kind == "desktop-select":
            screen.select(message.get("source"))
            encoder.reset()
            selected = {"type": "desktop-selected", "source": message["source"]}
            if type(message.get("selection")) is int:
                selected["selection"] = message["selection"]
            send(selected)
        elif kind == "desktop-frame":
            width, quality = message.get("width"), message.get("quality")
            if type(width) is not int or not 360 <= width <= 2560 or type(quality) is not int or not 30 <= quality <= 90:
                raise ScreenError("Invalid desktop frame parameters.")
            try:
                metadata, frame = encoder.encode(screen.capture(width), quality, message.get("base"))
            except ScreenError as problem:
                send({"type": "desktop-unavailable", "message": str(problem)})
                continue
            except Exception:
                if wayland:
                    raise
                send({"type": "desktop-unavailable", "message": "The selected display is unavailable."})
                continue
            check()
            if frame:
                send({"type": "desktop-frame", "bytes": len(frame), **metadata})
                packet(b"f", frame)
            else:
                send({"type": "desktop-unchanged"})
        elif kind == "desktop-control":
            screen.set_control(message.get("enabled") is True)
            clipboard.pending = None
        elif kind == "desktop-release":
            screen.release()
        elif screen.control:
            if kind in ("desktop-clipboard-get", "desktop-clipboard-set"):
                clipboard.receive(message, check)
            elif kind == "desktop-pointer":
                screen.mouse(message)
            elif kind == "desktop-key":
                screen.key(message)
                if message.get("tap") is True and message.get("down") is True:
                    screen.key({"code": message.get("code"), "down": False})
            elif kind == "desktop-text":
                text = message.get("text")
                if isinstance(text, str) and 0 < len(text) <= 512 and "\0" not in text:
                    screen.text(text)
            screen.flush()


def packet(kind: bytes, data: bytes) -> None:
    sys.stdout.buffer.write(struct.pack("!I", len(data) + 1) + kind + data)
    sys.stdout.buffer.flush()


def send(value: dict) -> None:
    packet(b"j", json.dumps(value).encode())


def save_setting(settings: dict) -> None:
    target = setting_file()
    target.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode="w", dir=target.parent, delete=False) as output:
        json.dump(settings, output)
    Path(output.name).replace(target)


def main(argv=None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("auto", "enable", "enable-rdp", "enable-vnc", "disable", "status", "serve"))
    parser.add_argument("--host", default="127.0.0.1", help="local desktop server IP")
    parser.add_argument("--port", type=int, help="desktop server port")
    parser.add_argument("--guacd-port", type=int, default=4822, help="local Apache guacd port")
    parser.add_argument("--username", help="RDP username")
    parser.add_argument("--domain", help="RDP login domain")
    parser.add_argument("--certificate", type=Path, help="trusted RDP server PEM certificate for a self-signed server")
    parser.add_argument("--tls-only", action="store_true", help="use TLS instead of RDP Network Level Authentication")
    parser.add_argument("--remote-app", help="optional server-published RemoteApp alias such as ||Editor")
    parser.add_argument("--join", help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    action = args.action
    if os.geteuid() == 0:
        raise SystemExit("Use the Unix account that owns the desktop.")
    if action == "disable":
        disabled_file().parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        disabled_file().touch(mode=0o600)
        setting_file().unlink(missing_ok=True)
        if legacy_setting() is not None:
            legacy_setting().unlink(missing_ok=True)
        print("TTY desktop sharing is off.")
        return
    if action == "auto":
        disabled_file().unlink(missing_ok=True)
        print("TTY can discover the local desktop on connection.")
        return
    if action == "status":
        try:
            settings = resolve_setting()
            label = "Discovered local desktop:" if "session" in settings else "Enrolled desktop provider:"
            print(label, settings.get("backend", "x11"))
        except (ScreenError, DesktopSessionError) as problem:
            print(str(problem))
            raise SystemExit(1) from None
        return
    if action in ("enable-rdp", "enable-vnc"):
        backend = action.split("-")[1]
        if not valid_server(args.host) or not valid_port(args.guacd_port) or args.port is not None and not valid_port(args.port):
            parser.error("Enter a desktop server IP and valid ports.")
        if backend == "vnc" and not ipaddress.ip_address(args.host).is_loopback:
            parser.error("Enroll a local VNC server on loopback.")
        if backend == "rdp" and not args.username:
            parser.error("Enter the desktop's RDP username with --username.")
        settings = {"backend":backend, "host":args.host, "guacd":args.guacd_port, "port":args.port or (
            3389 if backend == "rdp" else 5900), "username":args.username or "", "domain":args.domain or "",
            "security":"tls" if args.tls_only else "nla", "remote_app":args.remote_app or ""}
        if backend == "rdp" and args.certificate:
            import hashlib
            import ssl
            try:
                pem = args.certificate.read_text().strip("\0 \t\r\n")
                expected = hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()
                if expected != rdp_cert_fingerprint(args.host, settings["port"]):
                    raise ProviderError("The enrolled RDP certificate does not match the listening server.")
                settings["certificate"] = expected
            except (ValueError, OSError, ProviderError) as problem:
                raise SystemExit(str(problem)) from None
        settings["password"] = getpass.getpass(backend.upper() + " password: ")
        if not settings["password"]:
            raise SystemExit("Enter the desktop server password.")
        save_setting(settings)
        disabled_file().unlink(missing_ok=True)
        print("TTY desktop sharing enabled via " + backend.upper() + ".")
        return
    if action == "enable":
        if os.environ.get("XDG_SESSION_TYPE") == "wayland":
            raise SystemExit("Enroll your Wayland session with tty-desktop enable-rdp or enable-vnc.")
        display = os.environ.get("DISPLAY", "")
        authority = Path(os.environ.get("XAUTHORITY") or Path.home() / ".Xauthority").resolve()
        if not re.fullmatch(r":\d+(?:\.\d+)?", display):
            raise SystemExit("Run tty-desktop enable in the X11 session you want to share.")
        settings = {"display": display, "authority": str(authority)}
        try:
            Screen(settings).close()
        except ScreenError as problem:
            raise SystemExit(str(problem)) from None
        save_setting(settings)
        disabled_file().unlink(missing_ok=True)
        print("TTY desktop sharing enabled for this X11 display.")
        return
    screen = audio = None
    try:
        settings = resolve_setting()
        if settings.get("backend") in ("rdp", "vnc"):
            join = args.join if args.join and re.fullmatch(r"\$[A-Za-z0-9_-]{1,80}", args.join) else None
            asyncio.run(guac_serve(settings, read_setting, send, packet, join))
        else:
            screen = WaylandScreen(settings, key_name, MAX_PIXELS) if settings.get("backend") == "wayland" else Screen(settings)
            audio = DesktopAudio(send)
            run_screen(screen, settings, audio)
    except (ScreenError, DesktopSessionError, ProviderError, WaylandError) as problem:
        send({"type": "desktop-error", "message": str(problem)})
    except (BrokenPipeError, KeyboardInterrupt):
        pass
    except (OSError, ValueError, asyncio.TimeoutError, asyncio.IncompleteReadError):
        send({"type": "desktop-error", "message": "The desktop provider disconnected or timed out."})
    finally:
        if audio is not None:
            audio.close()
        if screen is not None:
            screen.close()


if __name__ == "__main__":
    main()
