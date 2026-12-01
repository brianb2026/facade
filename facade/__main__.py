"""facade: run `facade -h` for every command."""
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
    b.add_argument("--campaigns", action="store_true",
                   help="instead: how the DOJ domains link into campaigns on certificate history (cached crt.sh data)")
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
    cl = sub.add_parser("cluster", help="link candidates by shared infrastructure and update campaigns")
    cl.add_argument("--db", default="facade.db")
    cs = sub.add_parser("campaigns", help="list campaigns, or show one with its links and hunting queries")
    cs.add_argument("id", nargs="?")
    cs.add_argument("--db", default="facade.db")
    sp = sub.add_parser("spread", help="watch Bluesky for posts linking to candidates (runs until Ctrl+C)")
    sp.add_argument("--db", default="facade.db")
    sp.add_argument("--watch", nargs="*", default=[], help="extra domains to watch, e.g. for a test run")
    sh = sub.add_parser("shares", help="who shared a domain or campaign, and coordination between them (JSON)")
    sh.add_argument("target", nargs="?", help="a domain or campaign ID; omit for a list of shared domains")
    sh.add_argument("--db", default="facade.db")
    sw = sub.add_parser("sweep", help="what FACADE has seen of indicators from a report (a file, or stdin); JSON lines")
    sw.add_argument("file", nargs="?", type=Path)
    sw.add_argument("--db", default="facade.db")
    rp = sub.add_parser("report", help="print the report for a campaign or domain (the saved one, else a draft)")
    rp.add_argument("target")
    rp.add_argument("--export", action="store_true", help="also write report, STIX, MISP, CSV and blocklist to reports/")
    rp.add_argument("--db", default="facade.db")
    dk = sub.add_parser("desktop", help="open the dashboard in its own window (needs: uv sync --extra desktop)")
    dk.add_argument("--db", default="facade.db")
    ap = sub.add_parser("app", help="open the dashboard in your browser (runs until Ctrl+C)")
    ap.add_argument("--db", default="facade.db")
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--no-browser", action="store_true")
    dm = sub.add_parser("demo", help="open the dashboard on a made-up campaign (writes demo.db) to see every screen")
    dm.add_argument("--port", type=int, default=8081)
    sd = sub.add_parser("seed", help="add domains from public reporting (a file, or stdin), triage them and pivot to related ones")
    sd.add_argument("file", nargs="?", type=Path)
    sd.add_argument("--source", default="public reporting", help="where the list comes from, e.g. 'DFRLab, 2026-11-20'")
    sd.add_argument("--no-pivot", action="store_true", help="only add and triage the seeds")
    sd.add_argument("--db", default="facade.db")
    lr = sub.add_parser("labeler", help="Bluesky labeler for posts linking to confirmed fakes: setup (once), check, serve")
    lr.add_argument("action", choices=["setup", "check", "serve"])
    lr.add_argument("--handle", help="setup: the labeler's Bluesky account: its handle or its email")
    lr.add_argument("--new-key", action="store_true", help="setup: replace the signing key (if the old one may have leaked)")
    lr.add_argument("--endpoint", help="setup: the public https:// address that reaches `serve`")
    lr.add_argument("--pds", default="https://bsky.social", help="setup: the account's server")
    lr.add_argument("--host", default="127.0.0.1", help="serve: address to listen on (put a tunnel or proxy in front)")
    lr.add_argument("--port", type=int, default=8090)
    lr.add_argument("--db", default="facade.db")
    ml = sub.add_parser("mail", help="send report emails from your Gmail: setup once, then Send all under Confirmed")
    ml.add_argument("action", choices=["setup"])
    ml.add_argument("--from", dest="sender", required=True, help="the Gmail address to send from")
    ml.add_argument("--name", required=True, help="the name the emails come from and are signed with, e.g. Darwin")
    ml.add_argument("--db", default="facade.db")
    a = p.parse_args(argv)

    if a.cmd == "screen":
        screen = Screen()
        for name in a.names or (ln.strip() for ln in sys.stdin):
            if name:
                print(json.dumps(screen.check(name), ensure_ascii=False))
    elif a.cmd == "backtest":
        if a.campaigns:
            r = backtest.campaign_backtest()
            if a.json:
                print(json.dumps(r, indent=1))
            else:
                print(f"{r['in_campaigns']} of {r['doj_domains']} DOJ domains link into {r['campaigns']} campaigns "
                      f"(sizes {r['sizes']}) on certificate history alone")
                for g in r["groups"]:
                    print("  " + ", ".join(g))
                print(f"Alone: {', '.join(r['alone']) or 'none'}")
                print(f"Seeds {', '.join(r['seeds'])} reach {r['reached_from_seeds']} domains")
                print(f"Control: {r['background_domains']} unrelated lookalike domains form "
                      f"{r['background_links']} links ({r['background_in_campaigns']} domains in campaigns)")
            return 0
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
    elif a.cmd == "cluster":
        from . import campaigns
        print(json.dumps(campaigns.recluster(store.connect(a.db))))
    elif a.cmd == "campaigns":
        from . import campaigns
        db = store.connect(a.db)
        if a.id:
            print(json.dumps(campaigns.campaign_detail(db, a.id), indent=1, ensure_ascii=False))
        else:
            for c in campaigns.campaign_list(db):
                print(json.dumps(c, ensure_ascii=False))
    elif a.cmd == "spread":
        from .spread import Bluesky
        logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
        try:
            asyncio.run(Bluesky(store.connect(a.db), set(a.watch)).run())
        except KeyboardInterrupt:
            pass
    elif a.cmd == "shares":
        from . import campaigns, spread
        db = store.connect(a.db)
        if not a.target:
            for r in store.share_counts(db):
                print(json.dumps(r))
        else:
            detail = campaigns.campaign_detail(db, a.target) if a.target.upper().startswith("FCD-") else None
            domains = [m["registrable"] for m in detail["members"]] if detail else [a.target.lower()]
            print(json.dumps(spread.spread_report(db, domains), indent=1, ensure_ascii=False))
    elif a.cmd == "sweep":
        from . import hunt
        text = a.file.read_text(encoding="utf-8", errors="replace") if a.file else sys.stdin.read()
        for r in hunt.sweep(store.connect(a.db), text):
            print(json.dumps(r, ensure_ascii=False))
    elif a.cmd == "report":
        from . import exports, report
        db = store.connect(a.db)
        r = report.load(db, a.target)
        if not r:
            print(f"{a.target}: no such campaign or candidate")
            return 1
        print(r["markdown"])
        if a.export:
            out = exports.export_all(db, a.target, Path("reports"))
            print(f"Wrote {', '.join(out['files'])} to {out['folder']}", file=sys.stderr)
    elif a.cmd == "desktop":
        try:
            import webview  # noqa: F401
        except ImportError:
            print("The desktop window needs pywebview: run `uv sync --extra desktop` (or use `facade app` for the browser).")
            return 1
        from .app import desktop
        desktop(a.db)
    elif a.cmd == "app":
        from .app import serve
        serve(a.db, a.port, open_browser=not a.no_browser)
    elif a.cmd == "demo":
        from .app import serve
        from .demo import build
        serve(build(Path("demo.db")), a.port)
    elif a.cmd == "seed":
        from . import seeds
        from .triage import Triage
        logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
        db = store.connect(a.db)
        text = a.file.read_text() if a.file else sys.stdin.read()
        print(json.dumps(asyncio.run(seeds.run(db, Screen(), Triage(db), text, a.source, not a.no_pivot)), indent=1))
    elif a.cmd == "labeler":
        from aiohttp import web

        from . import labeler
        key = labeler.key_path(a.db)
        if a.action == "setup":
            if not (a.handle and a.endpoint):
                print("setup needs --handle and --endpoint")
                return 1
            did = asyncio.run(labeler.setup(store.connect(a.db), key, a.handle, a.endpoint, a.pds, a.new_key))
            print(f"{a.handle} ({did}) is now a labeler. Run `facade labeler serve` where {a.endpoint} reaches it.")
        elif a.action == "check":
            results = asyncio.run(labeler.check(store.connect(a.db), key))
            for ok, what in results:
                print(("ok    " if ok else "FAIL  ") + what)
            return 0 if all(ok for ok, _ in results) else 1
        else:
            logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
            try:
                app = labeler.make_app(a.db, key)
            except RuntimeError as e:
                print(e)
                return 1
            web.run_app(app, host=a.host, port=a.port, access_log=None)
    elif a.cmd == "mail":
        import getpass

        from . import mail
        print("Needs a Gmail app password (2-Step Verification on, then https://myaccount.google.com/apppasswords).")
        password = getpass.getpass(f"App password for {a.sender} (kept in your Keychain, not shown): ")
        try:
            mail.setup(store.connect(a.db), a.sender, a.name, password)
        except Exception as e:
            print(f"Not saved: {type(e).__name__}: {e}"[:300])
            return 1
        print(f"Ready: Send all under Confirmed sends as {a.name} <{a.sender}>.")
    elif a.cmd == "precision":
        print(json.dumps(store.precision(store.connect(a.db)), indent=1))
    else:
        for row in store.candidates(store.connect(a.db), a.min, a.limit, a.stage):
            print(json.dumps(row, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
