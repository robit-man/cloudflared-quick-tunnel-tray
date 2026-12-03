"""Desktop audio through the graphical user's local PulseAudio or PipeWire socket."""

import base64
import binascii
import os
import re
import secrets
import shutil
import stat
import subprocess
from pathlib import Path

RATE = 24000
MIC_BYTES = RATE // 50 * 2
PLAYBACK_BYTES = MIC_BYTES * 2
AUDIO_MESSAGES = {"desktop-audio", "desktop-mic"}
MIC_FORMAT = f"audio/L16;rate={RATE},channels=1"


def microphone_sample(data):
    if not isinstance(data, str) or len(data) != MIC_BYTES * 4 // 3:
        return None
    try:
        pcm = base64.b64decode(data, validate=True)
    except binascii.Error:
        return None
    return pcm if len(pcm) == MIC_BYTES else None


class DesktopAudio:
    def __init__(self, send, server=None):
        self.send = send
        self.record = self.play = None
        self.modules = []
        self.capture_buffer = bytearray()
        self.monitor = None
        path = server or Path(f"/run/user/{os.geteuid()}/pulse/native")
        self.environment = {**os.environ, "PULSE_SERVER": f"unix:{path}"}
        try:
            info = path.stat()
            if stat.S_ISSOCK(info.st_mode) and info.st_uid == os.geteuid() and shutil.which("pactl"):
                sink = self.control("get-default-sink")
                if re.fullmatch(r"[A-Za-z0-9_.-]+", sink) and not sink.startswith("tty_mic_"):
                    self.monitor = sink + ".monitor"
        except (OSError, subprocess.SubprocessError):
            pass
        self.playback = self.monitor is not None and bool(shutil.which("parec"))
        self.microphone = self.monitor is not None and bool(shutil.which("pacat"))

    def control(self, *arguments):
        return subprocess.run(
            ["pactl", *arguments], env=self.environment, stdin=subprocess.DEVNULL, capture_output=True,
            text=True, check=True, timeout=2,
        ).stdout.strip()

    def status(self, direction, enabled, message=None):
        self.send({"type": "desktop-audio-status", "direction": direction, "enabled": enabled,
                   **({"message": message} if message else {})})

    def start(self, direction):
        if direction == "playback" and self.playback:
            self.record = subprocess.Popen(
                ["parec", "--raw", "--format=s16le", f"--rate={RATE}", "--channels=2",
                 "--latency-msec=40", "--process-time-msec=20", f"--device={self.monitor}",
                 "--client-name=TTY desktop audio"],
                env=self.environment, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            )
            return
        if direction != "microphone" or not self.microphone:
            raise OSError("Audio is unavailable on the host.")
        name = "tty_mic_" + secrets.token_hex(6)
        self.load("module-null-sink", f"sink_name={name}", f"rate={RATE}", "channels=1", "channel_map=mono",
                  "sink_properties=device.description='TTY Microphone'")
        try:
            self.load("module-remap-source", f"master={name}.monitor", f"source_name={name}",
                      f"rate={RATE}", "channels=1", "channel_map=mono",
                      "source_properties=device.description='TTY Microphone'")
        except subprocess.CalledProcessError:
            pass  # The null sink's monitor also works as an input device.
        self.play = subprocess.Popen(
            ["pacat", "--playback", "--raw", "--format=s16le", f"--rate={RATE}", "--channels=1",
             "--latency-msec=40", f"--device={name}", "--client-name=TTY microphone"],
            env=self.environment, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        os.set_blocking(self.play.stdin.fileno(), False)

    def load(self, module, *arguments):
        identifier = self.control("load-module", module, *arguments)
        if not identifier.isdecimal():
            raise OSError("The sound server returned an invalid module ID.")
        self.modules.append(identifier)

    @staticmethod
    def stop(process):
        if process is None:
            return
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=.3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        (process.stdout or process.stdin).close()

    def stop_direction(self, direction):
        if direction == "playback":
            self.stop(self.record)
            self.record = None
            self.capture_buffer.clear()
            return
        self.stop(self.play)
        self.play = None
        while self.modules:
            try:
                self.control("unload-module", self.modules.pop())
            except (OSError, subprocess.SubprocessError):
                pass

    def close(self):
        self.stop_direction("playback")
        self.stop_direction("microphone")

    def receive(self, message):
        if message["type"] == "desktop-mic":
            if self.play is None:
                return
            pcm = microphone_sample(message.get("data"))
            if pcm is None:
                return
            try:
                os.write(self.play.stdin.fileno(), pcm)
            except BlockingIOError:
                pass  # Discard delayed samples instead of blocking remote input.
            except OSError:
                self.stop_direction("microphone")
                self.status("microphone", False, "The remote microphone stopped.")
            return
        direction = message.get("direction")
        if direction not in ("playback", "microphone"):
            return
        enabled = message.get("enabled") is True
        process = self.record if direction == "playback" else self.play
        if enabled and process is None:
            try:
                self.start(direction)
            except (OSError, subprocess.SubprocessError):
                self.stop_direction(direction)
                self.status(direction, False, "Audio is unavailable on the host.")
                return
        elif not enabled:
            self.stop_direction(direction)
        self.status(direction, enabled)

    def capture(self):
        data = os.read(self.record.stdout.fileno(), 16384)
        if not data:
            self.stop_direction("playback")
            self.status("playback", False, "The host's audio output stopped.")
            return
        self.capture_buffer.extend(data)
        end = len(self.capture_buffer) // PLAYBACK_BYTES * PLAYBACK_BYTES
        if end:
            # Keep up to 40 ms after a slow screen capture.
            start = max(0, end - 2 * PLAYBACK_BYTES)
            pcm = base64.b64encode(self.capture_buffer[start:end]).decode("ascii")
            del self.capture_buffer[:end]
            self.send({"type": "desktop-audio-pcm", "data": pcm})
