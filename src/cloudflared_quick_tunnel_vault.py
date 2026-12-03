"""Authenticated, atomic storage for qtty's saved remote endpoints."""

import base64
import fcntl
import getpass
import json
import os
import re
import secrets
import stat
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


FORMAT = b"qtty-vault\x01"
USER = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}")
ENDPOINT = re.compile(r"[0-9a-fA-F]{64}")
LINK = re.compile(r"tty=v3\.[0-9a-f]{64}\.[A-Za-z0-9_-]{43}")
HOST_KEY = re.compile(r"SHA256:[A-Za-z0-9+/]{43}")


def clean_password(value: str) -> bool:
    return isinstance(value, str) and len(value.encode()) <= 1024 and not any(char in value for char in "\0\r\n")


def validate(profile: dict) -> dict:
    fields = ("label", "endpoint", "user", "password", "sudo_password", "host_key")
    if not isinstance(profile, dict) or not all(isinstance(profile.get(field), str) for field in fields):
        raise ValueError("Invalid saved endpoint")
    entry = {field: profile[field] for field in fields}
    if not 0 < len(entry["label"]) <= 80 or not entry["label"].isprintable():
        raise ValueError("Enter a printable endpoint name (up to 80 characters)")
    endpoint = entry["endpoint"]
    if len(endpoint) > 300 or not (ENDPOINT.fullmatch(endpoint) or LINK.fullmatch(urlsplit(endpoint).fragment)):
        raise ValueError("Enter a 64-character Relay key or a TTY Relay link")
    if not USER.fullmatch(entry["user"]):
        raise ValueError("Enter a valid SSH username")
    if not all(clean_password(entry[field]) for field in ("password", "sudo_password")):
        raise ValueError("Enter a valid SSH and sudo password")
    if entry["host_key"] and not HOST_KEY.fullmatch(entry["host_key"]):
        raise ValueError("Invalid SSH host fingerprint")
    return entry


def capture() -> dict:
    with open("/dev/tty", encoding="utf-8") as terminal:
        def ask(label):
            print(label, end="", flush=True, file=sys.stderr)
            return terminal.readline().strip()

        print("\nSave a remote endpoint\n", file=sys.stderr)
        endpoint = getpass.getpass("Relay key or link: ").strip()
        user = ask(f"SSH username [{getpass.getuser()}]: ") or getpass.getuser()
        label = ask(f"Endpoint name [{user}]: ") or user
        password = getpass.getpass("Remote SSH password (blank to ask at connect): ")
        sudo_password = getpass.getpass("Remote sudo password (optional): ")
        return validate(dict(label=label, endpoint=endpoint, user=user, password=password,
                             sudo_password=sudo_password, host_key=""))


def cipher(key: bytes, salt: bytes) -> AESGCM:
    return AESGCM(HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=FORMAT).derive(key))


def private_file(path: Path, flags: int):
    fd = os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    info = os.fstat(fd)
    if stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and not info.st_mode & 0o077:
        return fd
    os.close(fd)
    raise ValueError("The qtty vault file is not private")


def load(path: Path, key: bytes) -> list[dict]:
    try:
        with os.fdopen(private_file(path, os.O_RDONLY), "rb") as stored:
            data = stored.read()
    except FileNotFoundError:
        return []
    if not data.startswith(FORMAT) or len(data) < len(FORMAT) + 50:
        raise ValueError("The qtty vault format is invalid")
    salt, ciphertext = data[len(FORMAT):len(FORMAT) + 32], data[len(FORMAT) + 32:]
    try:
        records = json.loads(cipher(key, salt).decrypt(bytes(12), ciphertext, FORMAT))
        if not isinstance(records, list):
            raise ValueError
        for entry in records:
            validate(entry)
            if not re.fullmatch(r"[a-f0-9]{32}", entry.get("id", "")):
                raise ValueError
    except (InvalidTag, ValueError, TypeError):
        raise ValueError("The qtty vault could not be decrypted") from None
    return records


def save(path: Path, key: bytes, records: list[dict]) -> None:
    # Each replacement derives its own random subkey, so the nonce is used once per key.
    salt = os.urandom(32)
    blob = FORMAT + salt + cipher(key, salt).encrypt(bytes(12), json.dumps(records).encode(), FORMAT)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as temporary:
        source = Path(temporary.name)
        try:
            temporary.write(blob)
            temporary.flush()
            os.fsync(temporary.fileno())
            os.replace(source, path)
        finally:
            source.unlink(missing_ok=True)
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def request(data: dict, directory: Path | None = None):
    key = base64.b64decode(data.get("key", ""), validate=True)
    if len(key) != 32 or os.getuid() == 0:
        raise ValueError("Unlock the vault from a regular user account")
    directory = directory or Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local/state") / "quick-tunnel"
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError("The qtty vault directory is not private")
    path = directory / "endpoints.vault"
    with os.fdopen(private_file(directory / "endpoints.lock", os.O_CREAT | os.O_RDWR), "rb") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        records = load(path, key)
        action = data.get("action")
        if action == "list":
            return [{field: record[field] for field in ("id", "label", "user")} for record in records]
        if action == "add":
            entry = {**validate(data.get("profile")), "id": secrets.token_hex(16)}
            records.append(entry)
            save(path, key, records)
            return None
        record = next((item for item in records if item["id"] == data.get("id")), None)
        if record is None:
            raise ValueError("Saved endpoint could not be found")
        if action == "get":
            return record
        if action == "remove":
            records.remove(record)
        elif action == "pin":
            fingerprint = data.get("host_key", "")
            if not isinstance(fingerprint, str) or not HOST_KEY.fullmatch(fingerprint) or (
                record["host_key"] and record["host_key"] != fingerprint
            ):
                raise ValueError("The saved SSH fingerprint changed")
            record["host_key"] = fingerprint
        else:
            raise ValueError("Unknown vault action")
        save(path, key, records)
        return None
