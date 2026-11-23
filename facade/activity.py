"""What FACADE is doing right now: a short in-memory feed the dashboard shows live."""
import collections
import itertools
import time

_ids = itertools.count(1)
events: collections.deque = collections.deque(maxlen=400)


def add(kind: str, text: str) -> None:
    """kind: collector, hit, triage, error."""
    events.append({"id": next(_ids), "t": time.strftime("%H:%M:%S"), "kind": kind, "text": text})


def recent(n: int = 200) -> list[dict]:
    return list(events)[-n:]
