"""facade screen | backtest | collect | candidates"""
import argparse
import asyncio
import json
import logging
import sys
from pathlib import Path

from . import backtest, store
from .names import Screen


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="facade")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("screen", help="score domain names (args, or one per line on stdin); prints JSON lines")
    s.add_argument("names", nargs="*")
    b = sub.add_parser("backtest", help="recall and lead time on published campaign domains")
    b.add_argument("--offline", action="store_true", help="use cached crt.sh dates only")
    b.add_argument("--background", type=Path, help="file of ordinary domains, one per line, to count false alarms")
    b.add_argument("--json", action="store_true")
    c = sub.add_parser("collect", help="follow all current CT logs and store candidates (runs until stopped)")
    c.add_argument("--db", default="facade.db")
    c.add_argument("--logs", nargs="*", help="only logs whose name contains one of these words, e.g. Willow Nimbus")
    k = sub.add_parser("candidates", help="print stored candidates as JSON lines, newest first")
    k.add_argument("--db", default="facade.db")
    k.add_argument("--min", type=int, default=0, help="minimum score (the triage total once triaged)")
    k.add_argument("--limit", type=int, default=50)
    k.add_argument("--stage", help="only this triage stage, e.g. analyst")
    t = sub.add_parser("triage", help="enrich, fetch and compare candidates (runs until stopped)")
    t.add_argument("--db", default="facade.db")
    t.add_argument("--once", action="store_true", help="one pass over the queue, then exit")
    t.add_argument("--limit", type=int, default=200, help="candidates per pass")
    t.add_argument("--direct", action="store_true",
                   help="fetch suspect pages from this machine's own address when no HTTPS_PROXY is set")
    lb = sub.add_parser("label", help="record your verdict on a candidate")
    lb.add_argument("domain")
    lb.add_argument("verdict", choices=["new", "investigating", "confirmed", "false-positive"])
    lb.add_argument("--note", default="")
    lb.add_argument("--db", default="facade.db")
    pr = sub.add_parser("precision", help="stage counts and precision of the analyst queue on your labels")
    pr.add_argument("--db", default="facade.db")
    ap = sub.add_parser("app", help="open the dashboard in your browser (runs until Ctrl+C)")
    ap.add_argument("--db", default="facade.db")
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--no-browser", action="store_true")
    a = p.parse_args(argv)

    if a.cmd == "screen":
        screen = Screen()
        for name in a.names or (ln.strip() for ln in sys.stdin):
            if name:
                print(json.dumps(screen.check(name), ensure_ascii=False))
    elif a.cmd == "backtest":
        result = backtest.run(offline=a.offline, background=a.background)
        print(json.dumps(result, indent=1)) if a.json else backtest.print_report(result)
    elif a.cmd == "collect":
        from .collector import Collector
        logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
        try:
            asyncio.run(Collector(store.connect(a.db)).run(a.logs))
        except KeyboardInterrupt:
            pass
    elif a.cmd == "triage":
        from .triage import Triage
        logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
        db = store.connect(a.db)
        t = Triage(db, direct=a.direct, proxy=store.get_setting(db, "proxy"))  # the dashboard's proxy, else HTTPS_PROXY
        if not t.fetching:
            logging.warning("No proxy: suspect pages will not be fetched (stage waiting-for-proxy). Turn on Cloudflare "
                            "WARP in proxy mode, set one in the dashboard or HTTPS_PROXY, or pass --direct.")
        elif t.proxy:
            logging.info("Suspect pages go through %s", t.proxy_source)
        try:
            asyncio.run(t.run(once=a.once, limit=a.limit))
        except KeyboardInterrupt:
            pass
    elif a.cmd == "label":
        if not store.set_verdict(store.connect(a.db), a.domain.lower(), a.verdict, a.note):
            print(f"{a.domain} is not a stored candidate (use its registrable domain, e.g. fox-news.top)")
            return 1
    elif a.cmd == "app":
        from .app import serve
        serve(a.db, a.port, open_browser=not a.no_browser)
    elif a.cmd == "precision":
        print(json.dumps(store.precision(store.connect(a.db)), indent=1))
    else:
        for row in store.candidates(store.connect(a.db), a.min, a.limit, a.stage):
            print(json.dumps(row, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
