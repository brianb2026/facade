"""Secrets in your macOS login Keychain (the labeler's signing key, the Gmail app password): encrypted, unlocked
only by your Mac login, never a file that could be copied, backed up or committed. Uses the built-in `security` tool."""
from __future__ import annotations

import re
import subprocess
import sys

AVAILABLE = sys.platform == "darwin"
FILE = ""  # "" is your login keychain
_NAME = re.compile(r"[A-Za-z0-9@._:+-]+")  # service and account names go into a `security -i` command line


def _security(*args: str, stdin: str | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(["security", *args], input=stdin, capture_output=True, text=True, timeout=30)


def get(service: str, account: str) -> str | None:
    if not (_NAME.fullmatch(service) and _NAME.fullmatch(account)):
        return None
    r = _security("find-generic-password", "-s", service, "-a", account, "-w", *filter(None, [FILE]))
    try:
        return bytes.fromhex(r.stdout.strip()).decode() if r.returncode == 0 else None
    except ValueError:  # an item not written by FACADE
        return None


def put(service: str, account: str, secret: str) -> None:
    if not (_NAME.fullmatch(service) and _NAME.fullmatch(account)):
        raise ValueError(f"unusual Keychain name: {service!r} / {account!r}")
    where = f' "{FILE}"' if FILE else ""
    # Stored as hex, so no character can break the command. It goes in on stdin: as an argument, any program on this
    # Mac could read it from the process list.
    _security("-i", stdin=f"add-generic-password -U -s {service} -a {account} -w {secret.encode().hex()}{where}\n")
    if get(service, account) != secret:
        raise RuntimeError("couldn't save to the Keychain (is it locked?)")
