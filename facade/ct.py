"""Read Certificate Transparency logs: classic RFC 6962 logs and tiled logs (c2sp.org/static-ct-api)."""
from __future__ import annotations

import base64
import json
import struct
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from cryptography import x509

LOG_LIST = "https://www.gstatic.com/ct/log_list/v3/log_list.json"
TILE = 256  # entries per full data tile
MAX_VALIDITY = timedelta(days=200)  # longest certificate lifetime allowed since March 2026


@dataclass
class Log:
    name: str
    url: str      # RFC 6962 base URL, or a tiled log's monitoring prefix; ends with "/"
    tiled: bool


@dataclass
class Entry:
    timestamp: datetime
    names: list[str]
    issuer: str


def current_logs(log_list: dict, now: datetime | None = None) -> list[Log]:
    """Usable or qualified logs that accept certificates being issued now (by their expiry window)."""
    now = now or datetime.now(timezone.utc)
    logs = []
    for op in log_list["operators"]:
        for kind, tiled in (("logs", False), ("tiled_logs", True)):
            for lg in op.get(kind, []):
                if not {"usable", "qualified"} & set(lg.get("state", {})):
                    continue
                ti = lg.get("temporal_interval")
                if ti:
                    start = datetime.fromisoformat(ti["start_inclusive"].replace("Z", "+00:00"))
                    end = datetime.fromisoformat(ti["end_exclusive"].replace("Z", "+00:00"))
                    if end <= now or start > now + MAX_VALIDITY:
                        continue
                url = lg["monitoring_url"] if tiled else lg["url"]
                logs.append(Log(lg["description"], url.rstrip("/") + "/", tiled))
    return logs


def tile_path(index: int, width: int = TILE) -> str:
    """Data tile path: 1234067 -> tile/data/x001/x234/067, with .p/<width> for a partial tile."""
    groups = f"{index:03d}"
    groups = [groups[max(i - 3, 0):i] for i in range(len(groups), 0, -3)][::-1]
    groups = [g.zfill(3) for g in groups]
    path = "tile/data/" + "/".join(["x" + g for g in groups[:-1]] + [groups[-1]])
    return path if width == TILE else f"{path}.p/{width}"


def parse_checkpoint(text: str) -> int:
    return int(text.split("\n")[1])  # line 1: origin, line 2: tree size


class _Reader:
    def __init__(self, data: bytes):
        self.data, self.pos = data, 0

    def take(self, n: int) -> bytes:
        if self.pos + n > len(self.data):
            raise ValueError("truncated entry")
        out = self.data[self.pos:self.pos + n]
        self.pos += n
        return out

    def num(self, size: int) -> int:
        return int.from_bytes(self.take(size), "big")

    def vec(self, len_size: int) -> bytes:
        return self.take(self.num(len_size))


def _timestamped_entry(r: _Reader) -> tuple[int, int, bytes | None]:
    """Reads a TimestampedEntry; returns (timestamp ms, entry type, the certificate DER for x509 entries)."""
    ts, etype = r.num(8), r.num(2)
    cert = None
    if etype == 0:
        cert = r.vec(3)
    elif etype == 1:
        r.take(32)  # issuer key hash
        r.vec(3)    # TBSCertificate: names are read from the full precertificate instead
    else:
        raise ValueError(f"unknown entry type {etype}")
    r.vec(2)  # CT extensions
    return ts, etype, cert


def parse_tile(data: bytes) -> list[Entry | None]:
    """All entries in a data tile, in order; None for an entry whose certificate could not be read."""
    r, out = _Reader(data), []
    while r.pos < len(data):
        ts, etype, cert = _timestamped_entry(r)
        if etype == 1:
            cert = r.vec(3)  # pre_certificate
        r.vec(2)  # chain fingerprints
        out.append(_entry(ts, cert))
    return out


def parse_rfc6962(item: dict) -> Entry | None:
    """One entry from get-entries: leaf_input is a MerkleTreeLeaf, extra_data holds the precertificate."""
    r = _Reader(base64.b64decode(item["leaf_input"]))
    r.take(2)  # version, leaf type
    ts, etype, cert = _timestamped_entry(r)
    if etype == 1:
        cert = _Reader(base64.b64decode(item["extra_data"])).vec(3)
    return _entry(ts, cert)


def _entry(ts: int, der: bytes) -> Entry | None:
    try:
        cert = x509.load_der_x509_certificate(der)
        try:
            names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
        except x509.ExtensionNotFound:
            names = [a.value for a in cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)]
        org = cert.issuer.get_attributes_for_oid(x509.NameOID.ORGANIZATION_NAME)
        issuer = org[0].value if org else cert.issuer.rfc4514_string()
    except Exception:  # malformed certificates exist in the logs; one bad entry must not stop the stream
        return None
    return Entry(datetime.fromtimestamp(ts / 1000, timezone.utc), [str(n) for n in names], str(issuer))


async def tree_size(session, log: Log) -> int:
    if log.tiled:
        async with session.get(log.url + "checkpoint") as resp:
            resp.raise_for_status()
            return parse_checkpoint(await resp.text())
    async with session.get(log.url + "ct/v1/get-sth") as resp:
        resp.raise_for_status()
        return (await resp.json(content_type=None))["tree_size"]


async def fetch_raw(session, log: Log, start: int, size: int, batch: int = TILE) -> tuple[bytes, int]:
    """Downloads the entries from index start onward: one tile, or one get-entries batch of up to `batch`.
    Returns (raw body, entries to skip at its start). Parsing is left to parse_raw, which may run elsewhere."""
    if log.tiled:
        index = start // TILE
        width = min(TILE, size - index * TILE)
        async with session.get(log.url + tile_path(index, width)) as resp:
            resp.raise_for_status()
            return await resp.read(), start - index * TILE
    end = min(start + batch - 1, size - 1)  # logs that cap a batch lower just return fewer
    async with session.get(log.url + "ct/v1/get-entries", params={"start": start, "end": end}) as resp:
        resp.raise_for_status()
        return await resp.read(), 0


def parse_raw(tiled: bool, body: bytes, skip: int = 0) -> list[Entry | None]:
    if tiled:
        return parse_tile(body)[skip:]
    return [parse_rfc6962(i) for i in json.loads(body)["entries"]]
