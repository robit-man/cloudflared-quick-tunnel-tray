"""Private machine identity and outbound transport for TTY Relay."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import stat
import tempfile
from dataclasses import dataclass, field
from pathlib import Path


TTY_SITE = "https://tty.pointblankllc.com/"
RELAY_URL = "wss://tty-relay.pointblankllc.com"
RELAY_MODE = "relay-tty"
MAX_FRAME = 65535
MAX_CLIENTS = 8
CLIENT_ID = re.compile(r"[0-9a-f]{32}")


def encode_relay_key(token: str) -> str:
    return base64.urlsafe_b64decode(token + "=").hex()


@dataclass(frozen=True)
class RelayIdentity:
    seed: bytes = field(repr=False)

    def derive(self, label: bytes) -> str:
        return base64.urlsafe_b64encode(hmac.digest(self.seed, label, "sha256")).decode("ascii").rstrip("=")

    @property
    def registration(self) -> str:
        return self.derive(b"pointblank-tty-relay-registration-v1")

    @property
    def address(self) -> str:
        return hashlib.sha256(self.registration.encode("ascii")).hexdigest()

    @property
    def token(self) -> str:
        return self.derive(b"pointblank-tty-relay-noise-v1")

    @property
    def admission(self) -> str:
        return hashlib.sha256(("tty-relay-admission-v1:" + self.token).encode("ascii")).hexdigest()

    @property
    def lookup(self) -> str:
        return hashlib.sha256(("tty-relay-lookup-v1:" + self.token).encode("ascii")).hexdigest()

    @property
    def peer_signing_seed(self) -> bytes:
        return hmac.digest(self.seed, b"pointblank-tty-relay-peer-signing-v1", "sha256")

    @property
    def peer_pin(self) -> dict[str, str]:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        public = Ed25519PrivateKey.from_private_bytes(self.peer_signing_seed).public_key()
        room = hmac.digest(self.token.encode("ascii"), b"pointblank.tty.rendezvous.v1:room", "sha256")
        return {"room": room.hex(), "public_key": public.public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        ).hex()}

    @property
    def link(self) -> str:
        return f"{TTY_SITE}#tty=v3.{self.address}.{self.token}"


def load_identity(path: Path, *, rotate: bool = False) -> RelayIdentity:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if not rotate:
        try:
            with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as existing:
                info = os.fstat(existing.fileno())
                seed = existing.read(33)
                if info.st_uid != os.getuid() or not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077 or len(seed) != 32:
                    raise ValueError("Invalid private Relay identity")
                return RelayIdentity(seed)
        except FileNotFoundError:
            pass
    seed = secrets.token_bytes(32)
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".relay-", delete=False) as temporary:
        temporary.write(seed)
        temporary.flush()
        os.fsync(temporary.fileno())
        staging = Path(temporary.name)
    try:
        if rotate:
            os.replace(staging, path)
        else:
            try:
                os.link(staging, path)
            except FileExistsError:
                return load_identity(path)
    finally:
        staging.unlink(missing_ok=True)
    return RelayIdentity(seed)


async def forward_terminals(wire, port: int) -> None:
    from websockets.exceptions import ConnectionClosed
    from websockets.legacy.client import connect

    peers = {}

    async def downstream(id, terminal):
        try:
            async for packet in terminal:
                if not isinstance(packet, bytes) or not 17 <= len(packet) <= MAX_FRAME:
                    return
                await wire.send(id.encode("ascii") + packet)
        except ConnectionClosed:
            pass
        finally:
            if peers.pop(id, None):
                await terminal.close()
                try:
                    await wire.send(json.dumps({"type": "close", "id": id}))
                except ConnectionClosed:
                    pass

    async def drop(id):
        peer = peers.pop(id, None)
        if peer:
            terminal, task = peer
            task.cancel()
            await terminal.close()
            await asyncio.gather(task, return_exceptions=True)

    try:
        async for packet in wire:
            if isinstance(packet, bytes):
                if not 49 <= len(packet) <= MAX_FRAME + 32:
                    raise ValueError("Invalid Relay frame")
                id = packet[:32].decode("ascii")
                peer = peers.get(id)
                if peer:
                    try:
                        await peer[0].send(packet[32:])
                    except ConnectionClosed:
                        await drop(id)
                continue
            message = json.loads(packet)
            id = message.get("id", "")
            if not isinstance(id, str) or not CLIENT_ID.fullmatch(id):
                raise ValueError("Invalid Relay terminal ID")
            action = message.get("type")
            if action == "close":
                await drop(id)
            elif action == "open" and id not in peers:
                if len(peers) >= MAX_CLIENTS:
                    await wire.send(json.dumps({"type": "close", "id": id}))
                    continue
                try:
                    terminal = await connect(
                        f"ws://127.0.0.1:{port}/ws/v2", open_timeout=3, close_timeout=0.5,
                        compression=None, max_size=MAX_FRAME, max_queue=4,
                    )
                except (OSError, asyncio.TimeoutError):
                    await wire.send(json.dumps({"type": "close", "id": id}))
                    continue
                peers[id] = (terminal, asyncio.create_task(downstream(id, terminal)))
            else:
                raise ValueError("Invalid Relay control message")
    finally:
        await asyncio.gather(*(drop(id) for id in list(peers)))


async def publish_relay(port: int, identity: RelayIdentity, *, on_ready, relay_url: str = RELAY_URL) -> None:
    from websockets.exceptions import WebSocketException
    from websockets.legacy.client import connect

    headers = {
        "X-TTY-Registration": identity.registration,
        "X-TTY-Admission": identity.admission,
        "X-TTY-Lookup": identity.lookup,
    }
    delay = 1
    announced = False
    while True:
        try:
            async with connect(
                f"{relay_url}/v1/host/{identity.address}", extra_headers=headers, open_timeout=8,
                ping_interval=20, ping_timeout=10, close_timeout=0.5,
                compression=None, max_size=MAX_FRAME + 32, max_queue=16,
            ) as wire:
                message = await asyncio.wait_for(wire.recv(), 8)
                if message != '{"type":"ready"}':
                    raise ValueError("Relay registration was rejected")
                if not announced:
                    on_ready()
                    announced = True
                delay = 1
                await forward_terminals(wire, port)
        except (OSError, asyncio.TimeoutError, WebSocketException, ValueError):
            pass
        await asyncio.sleep(delay)
        delay = min(15, delay * 2)


async def publish_peer_network(port: int, identity: RelayIdentity, config_path: Path, config: dict, on_ready) -> None:
    node = config.get("node", "/usr/bin/node")
    companion = config.get("companion")
    if not all(isinstance(path, str) and os.path.isabs(path) for path in (node, companion)):
        raise ValueError("Peer signaling requires absolute node and companion paths")
    request = json.dumps({
        "port": port, "token": identity.token, "configFile": str(config_path),
        "signingSeed": identity.peer_signing_seed.hex(),
    })
    delay = 1
    while True:
        process = None
        try:
            process = await asyncio.create_subprocess_exec(
                # The Linux broker disallows writable executable memory.
                node, "--jitless", companion, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL,
            )
            process.stdin.write(request.encode("utf-8") + b"\n")
            await process.stdin.drain()
            if await asyncio.wait_for(process.stdout.readline(), 15) == b"ready\n":
                on_ready()
                delay = 1
                while await process.stdout.read(4096):
                    pass
        except (OSError, asyncio.TimeoutError):
            pass
        finally:
            if process is not None and process.returncode is None:
                process.stdin.close()
                try:
                    await asyncio.wait_for(process.wait(), 3)
                except asyncio.TimeoutError:
                    process.kill()
                    await process.wait()
        await asyncio.sleep(delay)
        delay = min(15, delay * 2)


async def publish_network(port: int, identity: RelayIdentity, *, on_ready) -> None:
    path = Path.home() / ".config" / "pointblank-tty" / "signaling.json"
    try:
        config = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        config = {}
    if not isinstance(config, dict):
        raise ValueError("Invalid peer signaling configuration")
    use_relay = config.get("relay") is not False
    if not use_relay and not config.get("providers"):
        raise ValueError("No peer signaling providers are configured")

    announced = False

    def ready():
        nonlocal announced
        if not announced:
            announced = True
            on_ready()

    async def peers():
        try:
            await publish_peer_network(port, identity, path, config, ready)
        except ValueError:
            if not use_relay:
                raise

    tasks = []
    if use_relay:
        tasks.append(asyncio.create_task(publish_relay(port, identity, on_ready=ready)))
    if config.get("providers"):
        tasks.append(asyncio.create_task(peers()))
    try:
        await asyncio.gather(*tasks)
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
