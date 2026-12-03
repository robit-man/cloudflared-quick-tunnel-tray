"""File explorer over the authenticated terminal's OpenSSH SFTP channel."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import json
import os
import posixpath
import re
import secrets
import stat
import struct
import tempfile
import zipfile

from cloudflared_quick_tunnel_terminal import control_message


CHUNK = 64 * 1024
WINDOW = 2 * 1024 * 1024
EOF = 1
STATUS, HANDLE, DATA, NAME, ATTRS = 101, 102, 103, 104, 105


class FileError(Exception):
    pass


def string(value: bytes) -> bytes:
    return struct.pack(">I", len(value)) + value


def ref(path: bytes) -> str:
    return base64.urlsafe_b64encode(path).decode("ascii")


def path_arg(request: dict) -> bytes:
    value = request.get("ref")
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_=-]+", value):
        raise FileError("Invalid file location.")
    try:
        path = base64.b64decode(value, altchars=b"-_", validate=True)
    except ValueError as error:
        raise FileError("Invalid file location.") from error
    if not path.startswith(b"/") or b"\x00" in path:
        raise FileError("Invalid file location.")
    return path


def display(path: bytes) -> str:
    return path.decode("utf-8", "replace")


class Reader:
    def __init__(self, data: bytes) -> None:
        self.data = memoryview(data)
        self.offset = 0

    def take(self, length: int) -> bytes:
        end = self.offset + length
        if end > len(self.data):
            raise FileError("The SSH server sent a malformed file response.")
        result = bytes(self.data[self.offset:end])
        self.offset = end
        return result

    def u32(self) -> int:
        return struct.unpack(">I", self.take(4))[0]

    def u64(self) -> int:
        return struct.unpack(">Q", self.take(8))[0]

    def string(self) -> bytes:
        return self.take(self.u32())

    def attrs(self) -> dict:
        flags = self.u32()
        result = {}
        if flags & 1:
            result["size"] = self.u64()
        if flags & 2:
            self.take(8)
        if flags & 4:
            result["mode"] = self.u32()
        if flags & 8:
            self.u32()
            result["modified"] = self.u32()
        if flags & 0x80000000:
            for _ in range(self.u32()):
                self.string()
                self.string()
        return result


class Sftp:
    def __init__(self, process: asyncio.subprocess.Process) -> None:
        self.process = process
        self.sequence = 0

    async def exchange(self, payload: bytes) -> tuple[int, Reader]:
        self.process.stdin.write(string(payload))
        await self.process.stdin.drain()
        length = struct.unpack(">I", await self.process.stdout.readexactly(4))[0]
        # OpenSSH SFTP bounds a packet, independently of the total transfer size.
        if not 1 <= length <= 256 * 1024:
            raise FileError("The SSH server sent an invalid SFTP packet.")
        packet = await self.process.stdout.readexactly(length)
        return packet[0], Reader(packet[1:])

    async def request(self, kind, body, expected=STATUS, *, eof=False) -> Reader | None:
        self.sequence = (self.sequence + 1) & 0xffffffff
        reply, data = await self.exchange(struct.pack(">BI", kind, self.sequence) + body)
        if data.u32() != self.sequence:
            raise FileError("The SSH server returned a mismatched SFTP response.")
        if reply == STATUS:
            code = data.u32()
            if code == EOF and eof:
                return None
            if code == 0 and expected == STATUS:
                return data
            error = {
                2: "The path no longer exists.",
                3: "The SSH account does not have permission for this action.",
                8: "The SSH server does not support this file action.",
            }.get(code, "The SSH server could not complete this file action.")
            raise FileError(error)
        if reply != expected:
            raise FileError("The SSH server returned an unexpected SFTP response.")
        return data

    async def realpath(self, path: bytes) -> bytes:
        data = await self.request(16, string(path), NAME)
        if data.u32() != 1:
            raise FileError("The SSH server could not resolve this location.")
        return data.string()

    async def attrs(self, path: bytes) -> dict:
        return (await self.request(17, string(path), ATTRS)).attrs()

    async def mkdir(self, path: bytes) -> None:
        await self.request(14, string(path) + struct.pack(">II", 4, 0o700))

    async def entries(self, path: bytes):
        handle = (await self.request(11, string(path), HANDLE)).string()
        try:
            while data := await self.request(12, string(handle), NAME, eof=True):
                for _ in range(data.u32()):
                    name = data.string()
                    data.string()  # Server-formatted listing, including locale-dependent text.
                    attributes = data.attrs()
                    if name not in (b".", b"..") and b"/" not in name and b"\x00" not in name:
                        yield name, attributes
        finally:
            with contextlib.suppress(FileError, OSError, asyncio.IncompleteReadError):
                await self.request(4, string(handle))

    async def read(self, path: bytes, limit: int | None = None):
        handle = (await self.request(3, string(path) + struct.pack(">II", 1, 0), HANDLE)).string()
        try:
            offset = 0
            while limit is None or offset < limit:
                size = CHUNK if limit is None else min(CHUNK, limit - offset)
                reply = await self.request(5, string(handle) + struct.pack(">QI", offset, size), DATA, eof=True)
                if reply is None:
                    break
                contents = reply.string()
                if not 0 < len(contents) <= size:
                    raise FileError("The SSH server returned invalid file data.")
                offset += len(contents)
                yield contents
        finally:
            with contextlib.suppress(FileError, OSError, asyncio.IncompleteReadError):
                await self.request(4, string(handle))

    async def upload(self, path: bytes, size: int, wire) -> None:
        temporary = posixpath.join(posixpath.dirname(path), b".tty-upload-" + secrets.token_hex(16).encode())
        body = string(temporary) + struct.pack(">III", 2 | 8 | 32, 4, 0o600)
        handle = (await self.request(3, body, HANDLE)).string()
        done = False
        try:
            await message(wire, "upload-ready")
            offset = 0
            threshold = WINDOW
            while offset < size:
                data = await wire.recv()
                if not isinstance(data, bytes) or not 0 < len(data) <= min(CHUNK, size - offset):
                    raise FileError("The upload supplied unexpected data.")
                await self.request(6, string(handle) + struct.pack(">Q", offset) + string(data))
                offset += len(data)
                if offset >= threshold and offset < size:
                    await message(wire, "upload-continue")
                    threshold += WINDOW
            await self.request(4, string(handle))
            handle = None
            # Standard SFTP rename fails when the target already exists.
            await self.request(18, string(temporary) + string(path))
            done = True
        finally:
            with contextlib.suppress(FileError, OSError, asyncio.IncompleteReadError):
                if handle is not None:
                    await self.request(4, string(handle))
            if not done:
                with contextlib.suppress(FileError, OSError, asyncio.IncompleteReadError):
                    await self.request(13, string(temporary))


def entry(path: bytes, attributes: dict) -> dict:
    mode = attributes.get("mode", 0)
    kind = "folder" if stat.S_ISDIR(mode) else "link" if stat.S_ISLNK(mode) else "file"
    return {"name": display(posixpath.basename(path) or b"/"), "ref": ref(path), "kind": kind, **attributes}


async def message(wire, kind: str, **fields) -> None:
    await wire.send(json.dumps({"type": kind, **fields}, ensure_ascii=False, separators=(",", ":")))


async def download(wire, chunks, **fields) -> None:
    await message(wire, "download", **fields)
    sent = 0
    threshold = WINDOW
    async for data in chunks:
        await wire.send(data)
        sent += len(data)
        if sent >= threshold:
            if control_message(await wire.recv()).get("type") != "continue":
                raise FileError("The download was cancelled.")
            threshold += WINDOW


def zip_name(name: bytes) -> str:
    return display(name).replace("%", "%25").replace("\\", "%5C").replace(":", "%3A")


async def archive(sftp: Sftp, path: bytes, target) -> None:
    base = zip_name(posixpath.basename(path) or b"root")
    pending = [(path, base)]
    with zipfile.ZipFile(target, "w", allowZip64=True) as bundle:
        while pending:
            folder, relative = pending.pop()
            bundle.writestr(relative + "/", b"")
            async for name, attributes in sftp.entries(folder):
                source = posixpath.join(folder, name)
                archive_name = relative + "/" + zip_name(name)
                mode = attributes.get("mode", 0)
                if stat.S_ISDIR(mode):
                    pending.append((source, archive_name))
                elif stat.S_ISREG(mode):
                    with bundle.open(archive_name, "w", force_zip64=True) as output:
                        async for data in sftp.read(source):
                            output.write(data)


async def file_chunks(file):
    while data := file.read(CHUNK):
        yield data


def upload_name(value) -> bytes:
    if not isinstance(value, str) or not value or value in (".", "..") or "/" in value or "\x00" in value:
        raise FileError("Invalid upload name.")
    try:
        return value.encode()
    except UnicodeError:
        raise FileError("Invalid upload name.") from None


def upload_size(value) -> int:
    if type(value) is not int or not 0 <= value < 2 ** 53:
        raise FileError("Invalid upload size.")
    return value


async def upload_tree(wire, sftp: Sftp, parent: bytes, name: bytes) -> None:
    parent = await sftp.realpath(parent)
    staging = posixpath.join(parent, b".tty-upload-" + secrets.token_hex(16).encode())
    await sftp.mkdir(staging)
    created = [(15, staging)]
    folders = {(): staging}
    try:
        await message(wire, "tree-ready")
        while True:
            entry = control_message(await wire.recv())
            if entry.get("type") == "tree-finish":
                await sftp.request(18, string(staging) + string(posixpath.join(parent, name)))
                created.clear()
                return
            parts = entry.get("path")
            if entry.get("type") != "tree-entry" or not isinstance(parts, list) or not parts:
                raise FileError("Invalid folder upload entry.")
            parts = tuple(upload_name(part) for part in parts)
            if parts[:-1] not in folders:
                raise FileError("Create the parent directory before uploading its contents.")
            path = posixpath.join(folders[parts[:-1]], parts[-1])
            if entry.get("kind") == "folder":
                await sftp.mkdir(path)
                created.append((15, path))
                folders[parts] = path
            elif entry.get("kind") == "file":
                await sftp.upload(path, upload_size(entry.get("size")), wire)
                created.append((13, path))
            else:
                raise FileError("Invalid folder upload entry type.")
            await message(wire, "tree-entry-done")
    finally:
        for operation, path in reversed(created):
            with contextlib.suppress(FileError, OSError, asyncio.IncompleteReadError):
                await sftp.request(operation, string(path))


async def serve_files(wire, process, cwd: bytes | None) -> None:
    sftp = Sftp(process)
    packet, version = await asyncio.wait_for(sftp.exchange(struct.pack(">BI", 1, 3)), 8)
    if packet != 2 or version.u32() != 3:
        raise FileError("The SSH server did not offer SFTP v3.")
    home = await sftp.realpath(b".")
    if cwd:
        try:
            cwd = await sftp.realpath(cwd)
            if not stat.S_ISDIR((await sftp.attrs(cwd)).get("mode", 0)):
                cwd = None
        except FileError:
            cwd = None
    await message(wire, "files-ready", cwd=ref(cwd or home), folders=True)
    while True:
        request = control_message(await wire.recv())
        try:
            path = path_arg(request)
            kind = request.get("type")
            if kind == "list":
                path = await sftp.realpath(path)
                await message(wire, "directory", path=display(path), ref=ref(path),
                              parent=ref(posixpath.dirname(path) or b"/"))
                async for name, attrs in sftp.entries(path):
                    await message(wire, "entry", entry=entry(posixpath.join(path, name), attrs))
            elif kind == "info":
                await message(wire, "info", path=display(path), entry=entry(path, await sftp.attrs(path)))
            elif kind in ("download", "preview"):
                path = await sftp.realpath(path)
                attrs = await sftp.attrs(path)
                if stat.S_ISDIR(attrs.get("mode", 0)) and kind == "download":
                    await message(wire, "preparing")
                    with tempfile.TemporaryFile() as target:
                        await archive(sftp, path, target)
                        size = target.tell()
                        target.seek(0)
                        await download(wire, file_chunks(target), name=entry(path, attrs)["name"] + ".zip", size=size)
                elif stat.S_ISREG(attrs.get("mode", 0)):
                    size = attrs.get("size", 0)
                    limit = min(size, 2 * 1024 * 1024) if kind == "preview" else size
                    await download(wire, sftp.read(path, limit), name=entry(path, attrs)["name"],
                                   size=limit, truncated=limit < size)
                else:
                    raise FileError("Choose a regular file to preview or download.")
            elif kind == "upload":
                name = upload_name(request.get("name"))
                await sftp.upload(posixpath.join(path, name), upload_size(request.get("size")), wire)
            elif kind == "upload-tree":
                await upload_tree(wire, sftp, path, upload_name(request.get("name")))
            else:
                raise FileError("Unknown file action.")
            await message(wire, "done")
        except FileError as error:
            await message(wire, "file-error", message=str(error))
