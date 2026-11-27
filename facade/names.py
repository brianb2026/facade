"""Stage 1 name screen: does a new domain name use a watched outlet's or agency's name?

Every hit is a line of evidence with points, so the score always explains itself.
"""
from __future__ import annotations

import csv
import re
from dataclasses import dataclass
from pathlib import Path

import tldextract

DATA = Path(__file__).resolve().parent.parent / "data"
PASS_SCORE = 15  # stage 1 threshold from the design spec

# Offline: use the public suffix snapshot bundled with tldextract, never fetch it.
_extract = tldextract.TLDExtract(suffix_list_urls=())
# Security proxies that rewrite every site to <site>.<suffix>: Microsoft Defender for Cloud Apps (mcas.ms and variants).
PROXIES = re.compile(r"(admin-)?mcas(-gov)?(-df)?\.ms")

# Words a made-up local or national outlet is named with: "DC Weekly", "Chicago Chronicle", "The London Herald".
NEWS_WORDS = ("times", "herald", "chronicle", "gazette", "tribune", "post", "news", "daily", "weekly", "today",
              "journal", "observer", "courier", "dispatch", "reporter", "report", "inquirer", "sentinel", "press",
              "ledger", "monitor", "bulletin", "review", "telegraph", "express", "voice", "insider", "wire", "digest",
              "standard", "register", "beacon", "examiner", "record", "mirror", "star", "leader", "globe", "eagle",
              # in other languages: Russia's Pravda network (pravda-de.com, news-pravda.com) and Europe's outlet names
              "pravda", "vesti", "novosti", "izvestia", "zeitung", "nachrichten", "noticias", "nouvelles", "notizie", "novini")
# Country or language codes as a whole hyphen part (pravda-de, news-fr); ambiguous ones like "it", "in" and "be" are left out
CODES = set("de fr ru ua uk us pl cz sk hu ro bg rs hr si lt lv ee fi se dk nl es pt gr md ge am az kz ca au nz il tr en".split())
INVENTED_POINTS = 15  # enough to become a candidate; triage decides on registration age and shared infrastructure


def target(ev: dict) -> str:
    """"Le Monde (lemonde.fr)", or "a made-up news outlet" when there is no real site."""
    return f"{ev['imitates']} ({ev['real']})" if ev.get("real") else ev["imitates"]


def load_places(data: Path = DATA) -> frozenset[str]:
    with open(data / "places.txt", encoding="utf-8") as f:
        return frozenset(w for line in f if not line.startswith("#") for w in line.split())


# shortcut: a hand-picked subset of Unicode TR39 confusables; load the full confusables.txt in phase 1.
_CONFUSABLES = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j",
    "ѕ": "s", "ԁ": "d", "ɡ": "g", "ο": "o", "α": "a", "ν": "v", "ι": "i", "κ": "k", "ρ": "p",
    "τ": "t", "0": "o", "1": "l",
})


@dataclass(frozen=True)
class Target:
    name: str          # outlet or agency
    kind: str          # "news" or "gov"
    label: str         # the name as it appears in its domain: "spiegel", "washingtonpost"
    owned: frozenset   # registrable domains it owns
    common: bool = False  # the name is an ordinary word (Focus, Forward, Le Point): loose matches are only evidence


def load_watchlist(data: Path = DATA) -> list[Target]:
    targets = []
    with open(data / "watchlist.csv", newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            domains = frozenset(_registrable(d) for d in row["domains"].split())
            labels = row["labels"].split() or sorted({_extract(d).domain for d in row["domains"].split()})
            common = row.get("common", "").strip().lower() == "yes"
            targets += [Target(row["outlet"], "news", lab, domains, common) for lab in labels]
    with open(data / "dotgov-federal.csv", newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            d = row["Domain name"].strip().lower()
            targets.append(Target(row["Organization name"], "gov", _extract(d).domain, frozenset([d])))
    return targets


def normalize(name: str) -> str:
    """Lowercase, drop wildcard and trailing dot, decode punycode labels to Unicode."""
    name = name.strip().lower().rstrip(".").removeprefix("*.")
    labels = []
    for label in name.split("."):
        if label.startswith("xn--"):
            try:
                label = label.encode("ascii").decode("idna")
            except UnicodeError:
                pass  # undecodable punycode: keep it as is, it still gets screened
        labels.append(label)
    return ".".join(labels)


def _registrable(name: str) -> str:
    return _extract(name).top_domain_under_public_suffix


def osa_distance(a: str, b: str, limit: int = 2) -> int:
    """Edit distance counting adjacent swaps as one edit; returns limit+1 once it exceeds limit."""
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    prev2, prev = None, list(range(len(b) + 1))
    for i in range(1, len(a) + 1):
        cur = [i] + [0] * len(b)
        for j in range(1, len(b) + 1):
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a[i - 1] != b[j - 1]))
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        if min(cur) > limit:
            return limit + 1
        prev2, prev = prev, cur
    return min(prev[-1], limit + 1)


def _deletions(s: str, depth: int = 2) -> set[str]:
    out = frontier = {s}
    for _ in range(depth):
        frontier = {w[:i] + w[i + 1:] for w in frontier for i in range(len(w))}
        out = out | frontier
    return out


class Screen:
    def __init__(self, targets: list[Target] | None = None):
        self.targets = targets if targets is not None else load_watchlist()
        self.by_label: dict[str, list[Target]] = {}  # keyed without hyphens: "t-online" -> "tonline"
        self.owned: dict[str, str] = {}               # owned registrable domain -> by_label key
        for t in self.targets:
            key = t.label.replace("-", "")
            self.by_label.setdefault(key, []).append(t)
            self.owned.update(dict.fromkeys(t.owned, key))
        # Fuzzy rules only for names long enough not to match ordinary words by accident.
        self.long_labels = [lab for lab in self.by_label if len(lab) >= 6]
        # Typo index: every string reachable by deleting up to 2 letters from a label. Two strings within edit
        # distance 2 share an entry, so a name is only compared with the few labels it could be a typo of.
        # shortcut: misses typos that need a swap plus another edit (distance 3 without swaps); fine for stage 1.
        self.typo_index: dict[str, set[str]] = {}
        for lab in self.long_labels:
            for d in _deletions(lab):
                self.typo_index.setdefault(d, set()).add(lab)
        # Agency names are often plain words ("energy", "justice"), so "name plus words" is for outlets only.
        # shortcut: names under 5 letters (cnn, bild) are skipped here to avoid word noise; revisit with real misses.
        self.places = load_places()
        self.contain_labels = {lab for lab in self.by_label
                               if len(lab) >= 5 and any(t.kind == "news" for t in self.by_label[lab])}

    def invented(self, label: str) -> str:
        """"dc + weekly" when a name is a place plus news words (thelondonchronicle, dc-weekly, times-of-london)."""
        parts = label.split("-")
        if any(p in NEWS_WORDS for p in parts) and any(p in CODES for p in parts):
            return " + ".join(parts)
        flat = label.replace("-", "").removeprefix("the")
        words, rest = [], flat
        for _ in range(2):  # up to two news words at the end: chicagodailynews
            w = next((w for w in NEWS_WORDS if rest.endswith(w) and len(rest) > len(w)), None)
            if not w:
                break
            words.insert(0, w)
            rest = rest[:-len(w)]
        if words and rest in self.places:
            return f"{rest} + {' '.join(words)}"
        w = next((w for w in NEWS_WORDS if flat.startswith(w)), None)  # timesoflondon, newsohio
        if w:
            place = flat[len(w):].removeprefix("of")
            if place in self.places:
                return f"{w} + {place}"
        return ""

    def owns(self, name: str) -> bool:
        return _registrable(normalize(name)) in self.owned

    def owners(self, name: str) -> set[str]:
        """The outlets or agencies that own this name's domain, e.g. {"ABC News"} for abcnews.go.com."""
        key = self.owned.get(_registrable(normalize(name)))
        return {t.name for t in self.by_label.get(key, []) if name and _registrable(normalize(name)) in t.owned}

    def check(self, name: str) -> dict:
        domain = normalize(name)
        ext = _extract(domain)
        registrable = ext.top_domain_under_public_suffix
        result = {"domain": domain, "registrable": registrable, "score": 0, "evidence": []}
        if not ext.suffix or registrable in self.owned or PROXIES.fullmatch(registrable):
            return result  # not a public domain, the outlet's own, or a security proxy's copy

        label = ext.domain
        flat = label.replace("-", "")
        skeleton = flat.translate(_CONFUSABLES)
        hits: dict[str, tuple[int, str, Target]] = {}  # best hit per target label

        def hit(lab: str, points: int, why: str, gov_points: int | None = None, common_points: int | None = None) -> None:
            for t in self.by_label.get(lab, []):
                p = (gov_points if gov_points is not None and t.kind == "gov"
                     else common_points if common_points is not None and t.common else points)
                if p > hits.get(lab, (0,))[0]:
                    hits[lab] = (p, why, t)

        # Many agency names are plain words (example.gov, energy.gov), so the bare name elsewhere stays below the bar.
        # Two-letter names (fr.de, dw.com) turn up by chance on every TLD, so an exact match is only evidence.
        if flat in self.by_label:
            same = label == self.by_label[flat][0].label
            hit(flat, 12 if len(flat) <= 2 else 30 if same else 28,
                "same name on a different domain" if same else "same name with different hyphens", gov_points=12)
        # Digit swaps in short names (le0.cc) are mostly chance; Unicode lookalikes are always deliberate.
        if skeleton != flat and (not label.isascii() or len(skeleton) >= 6):
            hit(skeleton, 30, "same name spelled with lookalike characters")
        # Agency then "gov" (irs-gov, fbigov-portal) imitates; "gov" then a word (govcapital) is gov-tech naming.
        for word in {flat, skeleton}:
            i = word.find("gov")
            if i > 0:
                hit(word[:i], 0, "agency name with “gov” added", gov_points=25)
            elif i == 0 and word[3:]:
                hit(word[3:], 0, "“gov” followed by an agency name", gov_points=12)
        # Outlet name as whole hyphen-separated words (pravda-ua, nytimes-today), not inside a word (eaglepoint).
        tokens = label.split("-")
        for i in range(len(tokens)):
            for j in range(i + 1, len(tokens) + 1):
                joined = "".join(tokens[i:j])
                if joined != flat and joined in self.contain_labels:
                    hit(joined, 18, "name plus extra words", common_points=12)  # focus-studio, movingforward
        near = set().union(*(self.typo_index.get(d, ()) for d in _deletions(skeleton)))
        for lab in near:
            if lab in (flat, skeleton):
                continue
            d = osa_distance(skeleton, lab)
            if d == 1:
                hit(lab, 22, "one-character typo", gov_points=12, common_points=12)
            elif d == 2 and len(lab) >= 8:
                hit(lab, 12, "two-character typo")  # evidence only: alone it was mostly chance in live data
        # The real domain inside a subdomain: lemonde.fr.news-today.com, irs.gov.refund-check.com
        subs = ext.subdomain.split(".")
        for i in range(len(subs)):
            for k in (2, 3):
                key = self.owned.get(".".join(subs[i:i + k])) if i + k <= len(subs) else None
                # justice.gov.uk.example.com holds justice.gov.uk, not justice.gov
                if key and _extract(".".join(subs[i:])).top_domain_under_public_suffix == ".".join(subs[i:i + k]):
                    hit(key, 20, "real domain used as a subdomain of an unrelated domain")

        for points, why, t in sorted(hits.values(), key=lambda h: -h[0]):
            result["evidence"].append({
                "points": points, "why": why, "imitates": t.name, "kind": t.kind,
                "real": sorted(t.owned)[0],
            })
        made_up = self.invented(label) if not result["evidence"] else ""  # a watched outlet's name explains it better
        if made_up:
            result["evidence"].append({"points": INVENTED_POINTS, "why": f"made-up outlet name ({made_up})",
                                       "imitates": "a made-up news outlet", "kind": "invented", "real": ""})
        if result["evidence"]:
            result["score"] = result["evidence"][0]["points"]
        return result
