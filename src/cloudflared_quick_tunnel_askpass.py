#!/usr/bin/python3
"""Give a one-time password to OpenSSH over a private local socket."""

import os
import socket
import sys


def main():
    if (len(sys.argv) != 2 or sys.argv[1] != os.environ.get("TTY_ASKPASS_PROMPT")
            or os.environ.get("SSH_ASKPASS_PROMPT") == "confirm"):
        return 1
    try:
        with socket.socket(socket.AF_UNIX) as wire:
            wire.settimeout(90)
            wire.connect(os.environ["TTY_ASKPASS_SOCKET"])
            wire.sendall(bytes.fromhex(os.environ["TTY_ASKPASS_TOKEN"]))
            with wire.makefile("rb") as stream:
                answer = stream.readline(1026)
        if not 2 <= len(answer) <= 1025 or not answer.endswith(b"\n"):
            return 1
        sys.stdout.buffer.write(answer)
        sys.stdout.buffer.flush()
        return 0
    except (OSError, ValueError, KeyError):
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
