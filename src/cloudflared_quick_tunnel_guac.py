"""Use a local Apache guacd to attach an explicitly configured RDP or VNC desktop."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import socket
import ssl
import struct
import sys

from cloudflared_quick_tunnel_audio import MIC_FORMAT, microphone_sample

CLIPBOARD_CHUNK = 2048
CLIPBOARD_LIMIT = 1024 * 1024
GUAC_CLIPBOARD_LIMIT = 256 * 1024  # guacd's common clipboard buffer


def clipboard_chunk(value):
    if not isinstance(value, str) or len(value) > (CLIPBOARD_CHUNK + 2) // 3 * 4:
        raise ValueError("Invalid clipboard data.")
    try:
        data = base64.b64decode(value, validate=True)
    except ValueError:
        raise ValueError("Invalid clipboard data.") from None
    if len(data) > CLIPBOARD_CHUNK:
        raise ValueError("Invalid clipboard data.")
    return data


def check_clipboard(data):
    if len(data) > CLIPBOARD_LIMIT:
        raise ValueError("Clipboard text exceeds 1 MiB.")
    if b"\0" in data:
        raise ValueError("Clipboard text contains a null character.")
    try:
        data.decode("utf-8")
    except UnicodeError:
        raise ValueError("Clipboard data is not UTF-8 text.") from None


class ProviderError(Exception):
    pass


def instruction(*parts) -> bytes:
    values = map(str, parts)
    return (",".join(f"{len(value)}.{value}" for value in values) + ";").encode()


async def read_instruction(reader) -> list[str]:
    parts = []
    for _ in range(128):
        prefix = await reader.readuntil(b".")
        if len(prefix) > 7 or not prefix[:-1].isdigit():
            break
        size = int(prefix[:-1])
        if size > 4096:
            break
        parts.append((await reader.readexactly(size)).decode())
        separator = await reader.readexactly(1)
        if separator == b";":
            return parts
        if separator != b",":
            break
    raise ProviderError("The local guacd service returned an invalid handshake.")


def rdp_cert_fingerprint(host: str, port: int) -> str:
    # TPKT/X.224 Connection Request with the TLS and CredSSP protocol bits.
    request = struct.pack("!BBH", 3, 0, 19) + bytes.fromhex("0ee00000000000") + struct.pack("<BBHI", 1, 0, 8, 3)
    with socket.create_connection((host, port), timeout=4) as wire:
        wire.sendall(request)
        with wire.makefile("rb") as stream:
            header = stream.read(4)
            if len(header) != 4 or header[:2] != bytes((3, 0)):
                raise ProviderError("The enrolled server did not negotiate RDP.")
            length = int.from_bytes(header[2:], "big") - 4
            if not 15 <= length <= 4092:
                raise ProviderError("Invalid RDP connection confirmation.")
            response = stream.read(length)
            if len(response) != length:
                raise ProviderError("The enrolled RDP server closed the connection.")
            kind, _, size, protocol = struct.unpack("<BBHI", response[-8:])
            if kind != 2 or size != 8 or protocol not in (1, 2, 8):
                raise ProviderError("The enrolled RDP server must use TLS or Network Level Authentication.")
        # Inspect the certificate before any credentials are sent. The private
        # enrollment pins the expected certificate explicitly.
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        with context.wrap_socket(wire, server_hostname=host) as secured:
            return hashlib.sha256(secured.getpeercert(binary_form=True)).hexdigest()


async def connect(settings: dict, join: str | None):
    backend = settings["backend"]
    target, port = settings["host"], settings["port"]
    pin = settings.get("certificate")
    if backend == "rdp" and pin and not join:
        actual = await asyncio.to_thread(rdp_cert_fingerprint, target, port)
        if not hmac.compare_digest(actual, pin):
            raise ProviderError("The RDP certificate changed. Re-enroll it from the host.")
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection("127.0.0.1", settings["guacd"]), 4)
    except (OSError, asyncio.TimeoutError):
        raise ProviderError("Start Apache guacd on the enrolled loopback port.") from None
    try:
        writer.write(instruction("select", join or backend))
        await writer.drain()
        offered = await asyncio.wait_for(read_instruction(reader), 6)
        if not offered or offered[0] != "args":
            raise ProviderError("The local guacd service does not support the enrolled provider.")
        arguments = {
            "hostname":target, "port":port,
            "username":settings.get("username", ""), "password":settings.get("password", ""),
            "color-depth":24, "enable-drive":"false", "enable-printing":"false",
            "disable-copy":"false", "disable-paste":"false",
        }
        audio_formats = ()
        if backend == "rdp":
            audio_formats = ("audio/L16", "audio/L8")
            arguments.update({"security":settings.get("security","nla"), "ignore-cert":"true" if pin else "false",
                              "client-name":"TTY", "server-layout":"en-us-qwerty",
                              "remote-app":settings.get("remote_app", ""), "domain":settings.get("domain",""),
                              "disable-audio":"false", "enable-audio-input":"true"})
        width, height = settings.get("width", 1600), settings.get("height", 900)
        writer.writelines((
            instruction("size", width, height, 96),
            instruction("audio", *audio_formats), instruction("video"),
            instruction("image", "image/png", "image/jpeg", "image/webp"),
            instruction("connect", *(value if value.startswith("VERSION_") else arguments.get(value, "")
                                      for value in offered[1:]))
        ))
        await writer.drain()
        answer = await asyncio.wait_for(read_instruction(reader), 12)
        if len(answer) < 2 or answer[0] != "ready":
            raise ProviderError(f"The enrolled {backend.upper()} desktop refused the connection.")
        return reader, writer, answer[1]
    except BaseException:
        writer.close()
        raise


def permitted(parts: object, active: bool) -> bool:
    if not isinstance(parts, list) or not 2 <= len(parts) <= 8:
        return False
    if not all(isinstance(part, str) and len(part) < 96 and part.isascii() for part in parts):
        return False
    opcode, *fields = parts
    if opcode == "sync":
        return len(fields) == 1 and fields[0].isdigit()
    if opcode == "ack":
        return len(fields) == 3 and fields[0].isdigit() and fields[2].isdigit()
    if not active or not all(field.isdigit() for field in fields):
        return False
    if opcode == "key" and len(fields) == 2:
        return int(fields[0]) <= 0x110FFFF and fields[1] in ("0", "1")
    if opcode == "mouse" and 3 <= len(fields) <= 4:
        return max(map(int, fields[:2])) <= 32767 and int(fields[2]) <= 127
    return False


def clipboard_instruction(parts, pending):
    """Validate one plain-text Guacamole clipboard stream before forwarding it."""
    if (not isinstance(parts, list) or not 2 <= len(parts) <= 3 or
            not isinstance(parts[1], str) or not parts[1].isascii() or
            not parts[1].isdigit() or len(parts[1]) > 8):
        raise ValueError("Invalid clipboard stream.")
    opcode, index, *fields = parts
    if opcode == "clipboard" and fields == ["text/plain"] and pending is None:
        return (index, bytearray()), ()
    if pending is None or index != pending[0]:
        raise ValueError("Invalid clipboard stream.")
    data = pending[1]
    if opcode == "blob" and len(fields) == 1:
        chunk = clipboard_chunk(fields[0])
        if not chunk or len(data) + len(chunk) > GUAC_CLIPBOARD_LIMIT:
            raise ValueError("Invalid clipboard size.")
        data.extend(chunk)
        return pending, ()
    if opcode == "end" and not fields:
        check_clipboard(data)
        instructions = [instruction("clipboard", index, "text/plain")]
        instructions.extend(instruction("blob", index, base64.b64encode(data[n:n + CLIPBOARD_CHUNK]).decode())
                            for n in range(0, len(data), CLIPBOARD_CHUNK))
        instructions.append(instruction("end", index))
        return None, instructions
    raise ValueError("Invalid clipboard stream.")


async def serve(settings, read_setting, send, packet, join=None) -> None:
    reader, writer, connection = await connect(settings, join)
    pipe_reader = asyncio.StreamReader(limit=4096)
    loop = asyncio.get_running_loop()
    pipe, _ = await loop.connect_read_pipe(lambda: asyncio.StreamReaderProtocol(pipe_reader), sys.stdin.buffer)
    active = False
    keys = set()
    last_mouse = (0, 0, 0)

    def release():
        for key in keys:
            writer.write(instruction("key", key, 0))
        keys.clear()
        writer.write(instruction("mouse", last_mouse[0], last_mouse[1], 0))

    async def host_output():
        while data := await reader.read(49152):
            packet(b"g", data)

    async def browser_input():
        nonlocal active, last_mouse
        pending = None
        microphone = False
        audio_stream = None
        while line := await pipe_reader.readline():
            request = json.loads(line)
            if request.get("type") == "desktop-control":
                if active:
                    release()
                active = request.get("enabled") is True
                pending = None
            elif request.get("type") == "desktop-release":
                if active:
                    release()
            elif request.get("type") == "desktop-audio" and settings["backend"] == "rdp":
                if request.get("direction") == "microphone":
                    microphone = request.get("enabled") is True
                    if not microphone and audio_stream is not None:
                        writer.write(instruction("end", audio_stream))
                        audio_stream = None
                    send({"type":"desktop-audio-status", "direction":"microphone", "enabled":microphone})
            elif request.get("type") == "desktop-guac":
                parts = request.get("parts")
                if permitted(parts, active):
                    if parts[0] == "key" and parts[2] == "1" and request.get("tap") is True:
                        writer.write(instruction(*parts) + instruction("key", parts[1], 0))
                    elif parts[0] == "key":
                        if parts[2] == "1":
                            keys.add(parts[1])
                        else:
                            keys.discard(parts[1])
                        writer.write(instruction(*parts))
                    else:
                        if parts[0] == "mouse":
                            last_mouse = tuple(parts[1:4])
                        writer.write(instruction(*parts))
                elif (microphone and audio_stream is None and isinstance(parts, list) and len(parts) == 3
                      and parts[0] == "audio" and isinstance(parts[1], str)
                      and parts[1].isascii() and parts[1].isdigit() and len(parts[1]) <= 2 and int(parts[1]) < 64
                      and parts[2] == MIC_FORMAT and (pending is None or pending[0] != parts[1])):
                    audio_stream = parts[1]
                    writer.write(instruction(*parts))
                elif (audio_stream is not None and isinstance(parts, list) and len(parts) == 3
                      and parts[:2] == ["blob", audio_stream] and microphone_sample(parts[2]) is not None):
                    writer.write(instruction(*parts))
                elif isinstance(parts, list) and parts == ["end", audio_stream] and audio_stream is not None:
                    writer.write(instruction(*parts))
                    audio_stream = None
                elif active and isinstance(parts, list) and len(parts) >= 2 and parts[1] != audio_stream and parts[0] in ("clipboard", "blob", "end"):
                    try:
                        pending, commands = clipboard_instruction(parts, pending)
                        writer.writelines(commands)
                    except ValueError:
                        pending = None
            await writer.drain()

    async def observe_consent():
        while True:
            await asyncio.sleep(.5)
            if read_setting() != settings:
                raise ProviderError("Desktop sharing was stopped on the host.")

    async def heartbeat():
        while True:
            await asyncio.sleep(5)
            writer.write(instruction("nop"))
            await writer.drain()

    tasks = []
    try:
        send({"type":"desktop-ready", "backend":settings["backend"], "control":True, "clipboard":True, "keyboardTap":True,
              "audio":settings["backend"] == "rdp", "microphone":settings["backend"] == "rdp",
              "provider_id":connection,
              "sources":[{"id":"desktop", "title":settings.get("remote_app") or "Full desktop"}]})
        tasks = [asyncio.create_task(job()) for job in (host_output, browser_input, observe_consent, heartbeat)]
        done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in done:
            task.result()
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        if active and not writer.is_closing():
            release()
            try:
                await asyncio.wait_for(writer.drain(), .25)
            except (OSError, asyncio.TimeoutError):
                pass
        writer.close()
        pipe.close()
