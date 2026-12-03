#!/usr/bin/python3 -I
"""Release the per-user qtty vault key through an authorized sudo command."""

import fcntl
import os
import pwd
import re
import stat
import sys
from pathlib import Path
from tempfile import NamedTemporaryFile


KEY_DIRECTORY = Path("/var/lib/cloudflared-quick-tunnel/qtty-vault-keys")


def user_key(directory: Path, uid: int) -> bytes:
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise ValueError("Vault key directory is not private")
        fcntl.flock(fd, fcntl.LOCK_EX)
        path = directory / str(uid)
        if not path.exists() and not path.is_symlink():
            with NamedTemporaryFile(dir=directory, delete=False) as created:
                try:
                    created.write(os.urandom(32))
                    created.flush()
                    os.fsync(created.fileno())
                    os.link(created.name, path)
                finally:
                    Path(created.name).unlink(missing_ok=True)
            os.fsync(fd)
        with os.fdopen(os.open(str(uid), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd), "rb") as source:
            info = os.fstat(source.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
                raise ValueError("Vault key is not private")
            key = source.read(33)
            if len(key) != 32:
                raise ValueError("Vault key is invalid")
            return key
    finally:
        os.close(fd)


def main() -> int:
    uid = os.environ.get("SUDO_UID", "")
    if os.geteuid() or len(sys.argv) != 1 or not re.fullmatch(r"[1-9][0-9]{0,9}", uid):
        return 1
    try:
        if pwd.getpwuid(int(uid)).pw_name != os.environ.get("SUDO_USER"):
            return 1
        KEY_DIRECTORY.parent.mkdir(mode=0o700, exist_ok=True)
        state = KEY_DIRECTORY.parent.lstat()
        if not stat.S_ISDIR(state.st_mode) or state.st_uid != 0 or state.st_mode & 0o022:
            return 1
        sys.stdout.buffer.write(user_key(KEY_DIRECTORY, int(uid)))
    except (KeyError, OSError, ValueError):
        print("Quick Tunnel could not unlock this user's vault key.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
