"""Capture and control the signed-in user's GNOME desktop through Mutter."""

import ctypes
import os
import time
from contextlib import suppress

REMOTE = "org.gnome.Mutter.RemoteDesktop"
CAST = "org.gnome.Mutter.ScreenCast"
SAVER = "org.gnome.ScreenSaver"
DISPLAY_CONFIG = "org.gnome.Mutter.DisplayConfig"


class WaylandError(Exception):
    pass


class WaylandScreen:
    cursor_available = True
    can_control = True

    def __init__(self, settings, key_name, max_pixels):
        try:
            import gi
            gi.require_version("Gst", "1.0")
            from gi.repository import Gio, GLib, Gst
            from PIL import Image
            keysyms = ctypes.CDLL("libxkbcommon.so.0")
        except (ImportError, OSError, ValueError):
            raise WaylandError("The host is missing the installed Wayland capture dependencies.") from None

        self.Gio, self.GLib, self.Gst, self.Image = Gio, GLib, Gst, Image
        self.key_name = key_name
        self.key_symbol = keysyms.xkb_keysym_from_name
        self.key_symbol.argtypes = (ctypes.c_char_p, ctypes.c_int)
        self.key_symbol.restype = ctypes.c_uint32
        self.max_pixels = max_pixels
        self.control = self.closed = False
        self.keys = {}
        self.buttons = 0
        self.connection = self.remote = self.pipeline = self.sink = None
        self.sample = self.frame = self.frame_width = None
        self.size = self.node = None
        self.source = "desktop"
        self.monitors = {}
        runtime = settings["runtime"]
        os.environ["XDG_RUNTIME_DIR"] = runtime
        os.environ["PIPEWIRE_RUNTIME_DIR"] = runtime
        try:
            self.connection = Gio.DBusConnection.new_for_address_sync(
                f"unix:path={runtime}/bus",
                Gio.DBusConnectionFlags.AUTHENTICATION_CLIENT | Gio.DBusConnectionFlags.MESSAGE_BUS_CONNECTION,
                None, None,
            )
            self.saver = self.proxy(SAVER, "/org/gnome/ScreenSaver", SAVER)
            self.remote_provider = self.proxy(REMOTE, "/org/gnome/Mutter/RemoteDesktop", REMOTE)
            self.cast_provider = self.proxy(CAST, "/org/gnome/Mutter/ScreenCast", CAST)
            if not all(endpoint.get_name_owner() for endpoint in (self.remote_provider, self.cast_provider, self.saver)):
                raise WaylandError("Automatic Wayland capture is available on GNOME. This desktop has no enrolled provider.")
            self.saver.connect("g-signal", self.saver_signal)
            self.check_unlocked()
            Gst.init(None)
            self.start_capture("")
        except (GLib.Error, WaylandError) as problem:
            self.close()
            if isinstance(problem, WaylandError):
                raise
            raise WaylandError("GNOME could not open the desktop. Check that the graphical session is unlocked.") from None

    def start_capture(self, connector):
        remote_path, = self.call(self.remote_provider, "CreateSession")
        self.remote = self.proxy(REMOTE, remote_path, REMOTE + ".Session")
        self.remote.connect("g-signal", self.closed_signal)
        session_id = self.remote.get_cached_property("SessionId")
        cast_path, = self.call(self.cast_provider, "CreateSession", "(a{sv})", ({"remote-desktop-session-id": session_id},))
        capture = self.proxy(CAST, cast_path, CAST + ".Session")
        options = {"cursor-mode": self.GLib.Variant("u", 1)}
        stream_path, = self.call(capture, "RecordMonitor", "(sa{sv})", (connector, options))
        self.stream = self.proxy(CAST, stream_path, CAST + ".Stream")
        self.stream.connect("g-signal", self.stream_signal)
        self.call(self.remote, "Start")
        deadline = time.monotonic() + 4
        while self.node is None and time.monotonic() < deadline:
            self.dispatch()
            time.sleep(.01)
        if self.node is None:
            raise WaylandError("GNOME could not start the desktop video stream.")
        self.pipeline = self.Gst.parse_launch(
            f"pipewiresrc path={self.node} always-copy=true ! videoconvert ! "
            "video/x-raw,format=BGRx ! appsink name=frames max-buffers=1 drop=true sync=false"
        )
        self.sink = self.pipeline.get_by_name("frames")
        if self.pipeline.set_state(self.Gst.State.PLAYING) == self.Gst.StateChangeReturn.FAILURE:
            raise WaylandError("PipeWire could not start desktop capture.")

    def proxy(self, name, path, interface):
        return self.Gio.DBusProxy.new_sync(
            self.connection, self.Gio.DBusProxyFlags.DO_NOT_AUTO_START, None, name, path, interface, None,
        )

    def call(self, proxy, name, signature=None, args=()):
        parameters = self.GLib.Variant(signature, args) if signature else None
        return proxy.call_sync(name, parameters, self.Gio.DBusCallFlags.NO_AUTO_START, 2000, None).unpack()

    def saver_signal(self, _, sender, name, args):
        if name == "ActiveChanged" and args.unpack()[0]:
            self.closed = True

    def closed_signal(self, proxy, sender, name, args):
        if proxy == self.remote and name == "Closed":
            self.closed = True

    def stream_signal(self, proxy, sender, name, args):
        if proxy == self.stream and name == "PipeWireStreamAdded":
            self.node, = args.unpack()

    def dispatch(self):
        context = self.GLib.MainContext.default()
        while context.pending():
            context.iteration(False)
        if self.closed:
            raise WaylandError("The host desktop locked or ended. Reopen Desktop after signing in locally.")

    def check_unlocked(self):
        self.dispatch()
        try:
            unlocked = self.call(self.saver, "GetActive") == (False,)
        except self.GLib.Error:
            unlocked = False
        if not unlocked:
            raise WaylandError("Unlock the host desktop and retry.")

    def extensions(self):
        self.monitors = {"desktop": ""}
        try:
            config = self.proxy(DISPLAY_CONFIG, "/org/gnome/Mutter/DisplayConfig", DISPLAY_CONFIG)
            _, _, logical, _ = self.call(config, "GetCurrentState")
            for monitor in logical[:16]:
                connector = monitor[5][0][0]
                if connector:
                    self.monitors["screen." + connector] = connector
        except (self.GLib.Error, IndexError, TypeError, ValueError):
            pass
        return [{"id": source, "title": f"Display {connector}" if connector else "Primary display"}
                for source, connector in self.monitors.items()]

    def select(self, source):
        if source not in self.monitors:
            raise WaylandError("Choose a display from the current list.")
        self.release()
        if source != self.source:
            self.stop_capture()
            self.check_unlocked()
            try:
                self.start_capture(self.monitors[source])
            except self.GLib.Error:
                raise WaylandError("GNOME could not open the selected display.") from None
            self.source = source
            if self.control:
                self.set_control(True)

    def capture(self, width):
        self.dispatch()
        error = self.pipeline.get_bus().pop_filtered(self.Gst.MessageType.ERROR | self.Gst.MessageType.EOS)
        if error:
            raise WaylandError("The PipeWire desktop stream ended.")
        sample = self.sink.emit("try-pull-sample", (0 if self.sample else 50) * self.Gst.MSECOND)
        if sample is None and (self.sample is None or self.frame_width == width):
            return self.frame
        self.sample = sample or self.sample
        structure = self.sample.get_caps().get_structure(0)
        size = structure.get_value("width"), structure.get_value("height")
        buffer = self.sample.get_buffer()
        if min(size) < 1 or size[0] * size[1] > self.max_pixels or buffer.get_size() != size[0] * size[1] * 4:
            raise WaylandError("The Wayland desktop frame is too large or uses an unsupported pixel layout.")
        self.size = size
        ok, mapped = buffer.map(self.Gst.MapFlags.READ)
        if not ok:
            raise WaylandError("Could not read the Wayland desktop frame.")
        try:
            image = self.Image.frombytes("RGB", size, mapped.data, "raw", "BGRX")
        finally:
            buffer.unmap(mapped)
        image.thumbnail((width, width), self.Image.Resampling.BILINEAR)
        self.dispatch()
        self.frame_width, self.frame = width, image
        return image

    def notify(self, name, signature, *args):
        try:
            self.call(self.remote, name, signature, args)
        except self.GLib.Error:
            raise WaylandError("GNOME ended the desktop control session.") from None

    def set_control(self, enabled):
        self.release()
        self.control = enabled
        if enabled:
            # Register Mutter's virtual devices before the first actual input.
            self.notify("NotifyPointerMotionRelative", "(dd)", 0.0, 0.0)
            self.notify("NotifyKeyboardKeysym", "(ub)", 0, True)  # NoSymbol
            self.notify("NotifyKeyboardKeysym", "(ub)", 0, False)

    def release(self):
        if self.remote is None:
            return
        for symbol in self.keys.values():
            self.notify("NotifyKeyboardKeysym", "(ub)", symbol, False)
        self.keys.clear()
        self.set_buttons(0)

    def set_buttons(self, buttons):
        for bit, code in ((1, 272), (2, 273), (4, 274)):
            if (self.buttons ^ buttons) & bit:
                self.notify("NotifyPointerButton", "(ib)", code, bool(buttons & bit))
        self.buttons = buttons

    def mouse(self, message):
        x, y, buttons, wheel = (message.get(key) for key in ("x", "y", "buttons", "wheel"))
        if not self.size or any(type(value) not in (int, float) or not 0 <= value <= 1 for value in (x, y)):
            return
        if type(buttons) is not int or not 0 <= buttons <= 7 or type(wheel) is not int or wheel not in (-2, -1, 0, 1, 2):
            return
        self.notify("NotifyPointerMotionAbsolute", "(sdd)", self.stream.get_object_path(),
                    x * (self.size[0] - 1), y * (self.size[1] - 1))
        self.set_buttons(buttons)
        if wheel:
            self.notify("NotifyPointerAxisDiscrete", "(ui)", int(abs(wheel) == 2), 1 if wheel > 0 else -1)

    def key(self, message):
        code, down = message.get("code"), message.get("down")
        if not isinstance(code, str) or type(down) is not bool:
            return
        if down and code not in self.keys:
            name = self.key_name(code)
            symbol = self.key_symbol(name.encode("ascii"), 0) if name else 0
            if symbol:
                self.notify("NotifyKeyboardKeysym", "(ub)", symbol, True)
                self.keys[code] = symbol
        elif not down and code in self.keys:
            self.notify("NotifyKeyboardKeysym", "(ub)", self.keys.pop(code), False)

    def text(self, text):
        for char in text:
            self.dispatch()
            value = ord(char)
            if char in "\r\n\t":
                symbol = 0xff09 if char == "\t" else 0xff0d
            elif value < 32 or 127 <= value < 160 or 0xd800 <= value <= 0xdfff:
                continue
            else:
                symbol = value if value < 256 else 0x01000000 | value
            self.notify("NotifyKeyboardKeysym", "(ub)", symbol, True)
            self.notify("NotifyKeyboardKeysym", "(ub)", symbol, False)

    def flush(self):
        pass

    def stop_capture(self):
        if self.pipeline is not None:
            self.pipeline.set_state(self.Gst.State.NULL)
        if self.remote is not None:
            with suppress(WaylandError):
                self.release()
            remote, self.remote = self.remote, None
            with suppress(self.GLib.Error):
                self.call(remote, "Stop")
        self.stream = self.pipeline = self.sink = self.sample = None
        self.frame = self.frame_width = None
        self.node = self.size = None

    def close(self):
        self.stop_capture()
        if self.connection is not None:
            with suppress(self.GLib.Error):
                self.connection.close_sync(None)
