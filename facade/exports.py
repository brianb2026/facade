"""Machine-readable exports of a report's indicators: STIX 2.1, a MISP event, a defanged CSV and a DNS blocklist."""
from __future__ import annotations

import csv
import io
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path

from .report import defang, draft, gather, indicators

NS = uuid.UUID("6f1d8c56-4c2e-4f0a-9d6b-6d2a7f3b9e10")  # FACADE's namespace: the same input gives the same STIX IDs
PATTERN = {"domain": "domain-name:value", "ipv4": "ipv4-addr:value", "ipv6": "ipv6-addr:value", "url": "url:value"}
MISP = {"domain": ("domain", "Network activity"), "ipv4": ("ip-dst", "Network activity"), "ipv6": ("ip-dst", "Network activity"),
        "url": ("url", "Network activity"), "sha256": ("sha256", "Artifacts dropped"), "tracker": ("text", "Other")}


def _stamp(s: str | None) -> str:
    """STIX timestamps: UTC with milliseconds and a Z."""
    t = datetime.fromisoformat(s.replace("Z", "+00:00")) if s else datetime.now(timezone.utc)
    t = t if t.tzinfo else t.replace(tzinfo=timezone.utc)
    return t.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond // 1000:03d}Z"


def stix(g: dict, title: str) -> dict:
    now = _stamp(None)
    sid = lambda kind, key: f"{kind}--{uuid.uuid5(NS, key)}"  # noqa: E731
    identity = {"type": "identity", "spec_version": "2.1", "id": sid("identity", "facade"), "created": now, "modified": now,
                "name": "FACADE", "identity_class": "system"}
    main = {"type": "campaign" if g["campaign"] else "infrastructure", "spec_version": "2.1",
            "id": sid("campaign" if g["campaign"] else "infrastructure", g["target"]), "created": now, "modified": now,
            "created_by_ref": identity["id"], "name": title, "description": "Fake copies of news or government sites found by FACADE."}
    if not g["campaign"]:
        main["infrastructure_types"] = ["unknown"]  # STIX has no "fake news site" type
    objects = [identity, main]
    for i in indicators(g):
        if i["type"] not in PATTERN:
            continue
        value = i["value"].replace("\\", "\\\\").replace("'", "\\'")
        ind = {"type": "indicator", "spec_version": "2.1", "id": sid("indicator", f"{i['type']}:{i['value']}"),
               "created": now, "modified": now, "created_by_ref": identity["id"], "name": f"{i['type']} {defang(i['value'])}",
               "description": i["note"], "indicator_types": ["malicious-activity"], "pattern": f"[{PATTERN[i['type']]} = '{value}']",
               "pattern_type": "stix", "valid_from": _stamp(i["first_seen"])}
        rel = {"type": "relationship", "spec_version": "2.1", "id": sid("relationship", f"{ind['id']}>{main['id']}"),
               "created": now, "modified": now, "created_by_ref": identity["id"], "relationship_type": "indicates",
               "source_ref": ind["id"], "target_ref": main["id"]}
        objects += [ind, rel]
    return {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": objects}


def misp(g: dict, title: str) -> dict:
    attrs = [{"type": MISP[i["type"]][0], "category": MISP[i["type"]][1], "value": i["value"],
              "to_ids": i["type"] in ("domain", "ipv4", "ipv6", "url"), "comment": i["note"]} for i in indicators(g)]
    return {"Event": {"info": title, "date": datetime.now(timezone.utc).strftime("%Y-%m-%d"), "threat_level_id": "2",
                      "analysis": "1", "distribution": "0", "Tag": [{"name": "tlp:amber"}], "Attribute": attrs}}


def ioc_csv(g: dict) -> str:
    out = io.StringIO()
    w = csv.writer(out, lineterminator="\n")
    w.writerow(["type", "value_defanged", "first_seen", "note"])
    for i in indicators(g):
        w.writerow([i["type"], defang(i["value"]), (i["first_seen"] or "")[:10], i["note"]])
    return out.getvalue()


def rpz(g: dict) -> str:
    """A DNS response-policy zone: resolvers that load it answer NXDOMAIN for these domains and their subdomains."""
    lines = ["$TTL 300", "@ SOA localhost. root.localhost. 1 3600 600 86400 300", "  NS localhost.", ""]
    for i in indicators(g):
        if i["type"] == "domain":
            lines += [f"{i['value']} CNAME .", f"*.{i['value']} CNAME ."]
    return "\n".join(lines) + "\n"


def export_all(db, target: str, root: Path) -> dict:
    """Writes report.md (the saved report, else a draft) and every export into root/<target>/; returns the paths."""
    from .report import load
    g = gather(db, target)
    if not g:
        raise KeyError(target)
    title = draft(g).splitlines()[0].removeprefix("# ")
    folder = (root / g["target"]).resolve()
    if root.resolve() not in folder.parents:  # names come from certificates: never write outside root
        raise ValueError(f"unsafe report name {g['target']!r}")
    folder.mkdir(parents=True, exist_ok=True)
    files = {"report.md": load(db, g["target"])["markdown"], "stix.json": json.dumps(stix(g, title), indent=1),
             "misp.json": json.dumps(misp(g, title), indent=1), "indicators.csv": ioc_csv(g), "blocklist.rpz": rpz(g)}
    for name, text in files.items():
        (folder / name).write_text(text, encoding="utf-8")
    return {"folder": str(folder), "files": sorted(files)}
