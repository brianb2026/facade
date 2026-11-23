"""Stage 2: does the domain resolve, when and where was it registered, who hosts it."""
from __future__ import annotations

import asyncio
from datetime import date

DOH = "https://cloudflare-dns.com/dns-query"  # DNS over HTTPS, JSON API
RDAP = "https://rdap.org/domain/"              # redirects to the registry's RDAP server
BOOTSTRAP = "https://data.iana.org/rdap/dns.json"  # which RDAP server serves which TLD
RDAP_PER_HOST = 4                              # lookups at once per registry server
_bootstrap: dict | None = None
_per_host: dict[tuple, asyncio.Semaphore] = {}
TYPES = {"A": 1, "NS": 2, "TXT": 16, "AAAA": 28}


async def dns(session, name: str, rtype: str) -> list[str]:
    params = {"name": name, "type": rtype}
    async with session.get(DOH, params=params, headers={"Accept": "application/dns-json"}) as resp:
        resp.raise_for_status()
        data = await resp.json(content_type=None)
    want = TYPES[rtype]
    return [a["data"].strip('"').rstrip(".").lower() for a in data.get("Answer", []) if a.get("type") == want]


def parse_rdap(data: dict) -> dict:
    registered = next((e["eventDate"][:10] for e in data.get("events", []) if e.get("eventAction") == "registration"), None)
    registrar = None
    for ent in data.get("entities", []):
        if "registrar" in ent.get("roles", []):
            fn = [v for v in ent.get("vcardArray", [None, []])[1] if v[0] == "fn"]
            registrar = fn[0][3] if fn else ent.get("handle")
    return {"registered": registered, "registrar": registrar}


async def rdap_url(session, domain: str) -> str:
    """The registry's own RDAP server for this TLD (IANA's bootstrap list), else the rdap.org redirector."""
    global _bootstrap
    if BOOTSTRAP and _bootstrap is None:
        try:
            async with session.get(BOOTSTRAP) as resp:
                resp.raise_for_status()
                data = await resp.json(content_type=None)
            _bootstrap = {tld: urls[0].rstrip("/") + "/" for tlds, urls in data["services"] for tld in tlds}
        except Exception:  # the redirector still works, only slower and more rate-limited
            _bootstrap = {}
    base = (_bootstrap or {}).get(domain.rsplit(".", 1)[-1])
    return f"{base}domain/{domain}" if base else RDAP + domain


async def rdap(session, domain: str) -> dict:
    url = await rdap_url(session, domain)
    host = url.split("/")[2]
    key = (id(asyncio.get_running_loop()), host)
    limit = _per_host.setdefault(key, asyncio.Semaphore(RDAP_PER_HOST))
    for attempt in (1, 2):
        async with limit, session.get(url) as resp:
            if resp.status == 404:  # no RDAP for this TLD, or not registered
                return {"registered": None, "registrar": None}
            if resp.status == 429 and attempt == 1:  # registries limit lookups: wait as asked, once
                wait = resp.headers.get("Retry-After", "")
                await asyncio.sleep(min(int(wait), 30) if wait.isdigit() else 5)
                continue
            resp.raise_for_status()
            return parse_rdap(await resp.json(content_type=None))


async def asn(session, ip: str) -> str | None:
    """Hosting network from Team Cymru's DNS service, e.g. "AS13335 CLOUDFLARENET". IPv4 only."""
    rev = ".".join(reversed(ip.split(".")))
    origin = await dns(session, f"{rev}.origin.asn.cymru.com", "TXT")
    if not origin:
        return None
    num = origin[0].split("|")[0].strip().split()[0]
    name = await dns(session, f"AS{num}.asn.cymru.com", "TXT")
    return f"AS{num} {name[0].split('|')[-1].strip().split()[0].upper()}" if name else f"AS{num}"


async def enrich(session, domain: str) -> dict:
    ips = await dns(session, domain, "A")
    ns = sorted(await dns(session, domain, "NS"))
    info = {"ips": ips, "ns": ns, "asn": await asn(session, ips[0]) if ips else None}
    try:
        info |= await rdap(session, domain)
    except Exception as e:  # registration data is useful but not essential; keep going without it
        info |= {"registered": None, "registrar": None, "rdap_error": str(e)}
    return info


def days_between(earlier: str | None, later: str | None) -> int | None:
    if not earlier or not later:
        return None
    return (date.fromisoformat(later[:10]) - date.fromisoformat(earlier[:10])).days
