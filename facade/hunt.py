"""Sweep indicators: paste a list from someone else's report and see what FACADE has seen of each one."""
from __future__ import annotations

import ipaddress
import re

from . import store
from .spread import registrable

_TRACKER = re.compile(r"\b(UA-\d{4,10}-\d{1,4}|G-[A-Z0-9]{8,12}|GTM-[A-Z0-9]{5,8}|ca-pub-\d{10,20})\b")
_HASH = re.compile(r"\b[0-9a-f]{64}\b", re.I)
_URL = re.compile(r"\bhttps?://[^\s\"'<>]+", re.I)
_TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9.\-:]*[A-Za-z0-9]")


def refang(text: str) -> str:
    """Undo the usual defanging in threat reports: hxxp, [.], (.), [dot], [:]."""
    text = re.sub(r"\bhxxp", "http", text, flags=re.I)
    text = re.sub(r"\[\.\]|\(\.\)|\[dot\]|\(dot\)", ".", text, flags=re.I)
    return text.replace("[:]", ":").replace("[://]", "://")


def parse(text: str) -> list[tuple[str, str]]:
    """(kind, value) for every indicator in free text: url, domain, ip, hash (icon SHA-256), tracker."""
    text, out = refang(text), []
    for u in _URL.findall(text):
        out.append(("url", u.rstrip(".,);")))
    rest = _URL.sub(" ", text)
    out += [("tracker", t) for t in _TRACKER.findall(rest)]
    out += [("hash", h.lower()) for h in _HASH.findall(rest)]
    rest = _HASH.sub(" ", _TRACKER.sub(" ", rest))
    for tok in _TOKEN.findall(rest):
        tok = tok.lower().strip(".")
        try:
            out.append(("ip", str(ipaddress.ip_address(tok))))
            continue
        except ValueError:
            pass
        if "." in tok and registrable("http://" + tok):
            out.append(("domain", tok))
    return list(dict.fromkeys(out))


def sweep(db, text: str) -> list[dict]:
    """For each indicator: the candidates, infrastructure, campaigns and posts it matches."""
    rows = store.candidates(db, limit=1_000_000)
    by_reg = {r["registrable"]: r for r in rows}
    results = []
    for kind, value in parse(text)[:500]:
        hits = []

        def add(r, why):
            hits.append({"domain": r["registrable"], "why": why, "stage": r["stage"] or "untriaged",
                         "score": r["total"] if r["total"] is not None else r["score"], "campaign": r["campaign"]})
        if kind in ("url", "domain"):
            reg = registrable(value if kind == "url" else "http://" + value)
            host = value.split("/")[2] if kind == "url" else value
            if reg in by_reg:
                add(by_reg[reg], "is a candidate" if host in (reg, by_reg[reg]["name"]) else f"is a candidate ({host})")
            for r in rows:
                if r["registrable"] != reg and reg in {registrable(u) for u in (r["details"] or {}).get("chain") or []}:
                    add(r, f"redirects through {reg}")
            posts = db.execute("SELECT count(*), count(DISTINCT account) FROM posts WHERE registrable = ?", (reg,)).fetchone()
            if posts[0]:
                hits.append({"domain": reg, "why": f"shared on Bluesky: {posts[0]} posts by {posts[1]} accounts",
                             "stage": None, "score": None, "campaign": None, "spread": True})
        else:
            field = {"ip": "ips", "hash": "icon", "tracker": "trackers"}[kind]
            for r in rows:
                v = (r["details"] or {}).get(field)
                if not v:
                    continue
                if kind == "tracker":  # stored with a prefix: "ga:UA-1234-1"
                    match = any(t.split(":", 1)[-1] == value for t in v)
                else:
                    match = value in v if isinstance(v, list) else v == value
                if match:
                    add(r, {"ip": "resolves to this address", "hash": "has this site icon",
                            "tracker": "carries this tracking ID"}[kind])
        results.append({"kind": kind, "value": value, "matches": hits})
    return results
