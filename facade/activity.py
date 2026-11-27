"""What FACADE is doing right now: a short in-memory feed the dashboard shows live."""
import collections
import itertools
import subprocess
import sys
import time

_ids = itertools.count(1)
events: collections.deque = collections.deque(maxlen=400)


def add(kind: str, text: str) -> None:
    """kind: collector, hit, triage, error."""
    events.append({"id": next(_ids), "t": time.strftime("%H:%M:%S"), "kind": kind, "text": text})


NOTIFY = False  # the dashboard turns this on; tests and command-line runs stay quiet


def notify(text: str) -> None:
    """A macOS notification, for things worth looking up from other work (a new analyst-stage domain, a takedown)."""
    if NOTIFY and sys.platform == "darwin":
        # the text goes in as an argument, never into the script, so a domain name can't inject AppleScript
        subprocess.Popen(["osascript", "-e", "on run argv", "-e", 'display notification (item 1 of argv) with title "FACADE"',
                          "-e", "end run", text[:200]], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def recent(n: int = 200) -> list[dict]:
    return list(events)[-n:]
