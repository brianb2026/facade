"""Local web dashboard: run the collector and triage, browse and label candidates, backtest, screen names."""
from __future__ import annotations

import asyncio
import collections
import logging
import re
import sqlite3
import time
from pathlib import Path

from aiohttp import web

from . import activity, backtest, campaigns, disclose, exports, hunt, pages, report, spread, store
from .collector import Collector
from .names import Screen
from .triage import Triage

WEB = Path(__file__).parent / "web"
REPORTS = Path.cwd() / "reports"   # exports land here (git ignores it: live indicators stay private until disclosed)
CHECK_EVERY = 3600                 # seconds between takedown checks of reported domains
LOCAL_HOSTS = {"127.0.0.1", "localhost", "[::1]"}


class LogBuffer(logging.Handler):
    def __init__(self, size: int = 300):
        super().__init__()
        self.lines = collections.deque(maxlen=size)
        self.setFormatter(logging.Formatter("%(asctime)s %(message)s", "%H:%M:%S"))

    def emit(self, record):
        self.lines.append(self.format(record))


@web.middleware
async def local_only(request, handler):
    # The dashboard controls this machine's collector: refuse other host names (DNS rebinding) and
    # cross-site form posts (a browser can't add the custom header without a CORS preflight we never allow).
    if request.host.rsplit(":", 1)[0] not in LOCAL_HOSTS:
        raise web.HTTPForbidden(text="FACADE's dashboard only answers on localhost")
    if request.method == "POST" and request.headers.get("X-Facade") != "1":
        raise web.HTTPForbidden(text="missing X-Facade header")
    return await handler(request)


class Dashboard:
    def __init__(self, db_path, log: LogBuffer):
        self.db = store.connect(db_path)
        self.screen = Screen()
        self.collector = Collector(self.db, self.screen)
        self.triage = Triage(self.db, proxy=store.get_setting(self.db, "proxy"))
        self.bluesky = spread.Bluesky(self.db)
        self.log = log
        self.tasks: dict[str, asyncio.Task] = {}
        self.errors: dict[str, str] = {}
        self.last = (time.monotonic(), dict(self.collector.stats))
        self.rates = dict.fromkeys(self.collector.stats, 0)

    def running(self, name: str) -> bool:
        return name in self.tasks and not self.tasks[name].done()

    def background(self, name: str, coro) -> asyncio.Task:
        task = self.tasks[name] = asyncio.create_task(coro)

        def finished(t: asyncio.Task):
            if not t.cancelled() and t.exception():
                self.errors[name] = str(t.exception())
                logging.getLogger("facade").error("%s stopped: %s", name, t.exception())
                activity.add("error", f"{name} stopped: {t.exception()}")
        task.add_done_callback(finished)
        return task

    def start(self, name: str, direct: bool = False) -> None:
        if self.running(name):
            return
        self.errors.pop(name, None)
        if name == "triage":
            self.triage.direct = direct
            activity.add("triage", "started" + (" (fetching suspect pages directly)" if direct and not self.triage.proxy else ""))
        runs = {"collector": self.collector.run, "triage": self.triage.run, "bluesky": self.bluesky.run}
        self.background(name, runs[name]())

    def stop(self, name: str) -> None:
        if self.running(name):
            self.tasks[name].cancel()
            if name == "triage":
                activity.add("triage", "stopped")

    def set_proxy(self, url: str) -> None:
        store.set_setting(self.db, "proxy", url)
        self.triage.saved_proxy = url
        self.triage.refresh_proxy()
        activity.add("triage", (f"proxy set to {_hide_login(url)}" if url else "proxy cleared")
                     + (f"; using {self.triage.proxy_source}" if not url and self.triage.proxy else "")
                     + ("; candidates waiting for a proxy are checked on the next pass" if self.triage.proxy else ""))

    def status(self) -> dict:
        now, (then, before) = time.monotonic(), self.last
        if now - then >= 5:
            self.rates = {k: round((v - before[k]) / (now - then)) for k, v in self.collector.stats.items()}
            self.last = (now, dict(self.collector.stats))
        saved = store.get_setting(self.db, "proxy")
        self.triage.refresh_proxy()  # notices WARP being switched on or off
        logs = sorted(({**v, "behind": max(v["size"] - v["next"], 0)} for v in self.collector.logs.values()),
                      key=lambda v: v["name"])
        return {
            "collector": {"running": self.running("collector"), "error": self.errors.get("collector"),
                          "stats": self.collector.stats, "rates": self.rates, "logs": logs,
                          "recent_names": list(self.collector.recent_names)},
            "triage": {"running": self.running("triage"), "error": self.errors.get("triage"),
                       "direct": self.triage.direct, "state": self.triage.state},
            "proxy": {"url": _hide_login(self.triage.proxy), "saved": saved, "source": self.triage.proxy_source},
            "bluesky": {"running": self.running("bluesky"), "error": self.errors.get("bluesky"),
                        "state": self.bluesky.state if self.running("bluesky") else "stopped", "stats": self.bluesky.stats},
            "precision": store.precision(self.db),
            "activity": activity.recent(150),
            "log": list(self.log.lines)[-80:],
        }


def _hide_login(url: str) -> str:
    """http://user:secret@host:8080 -> http://host:8080, for display."""
    return re.sub(r"//[^/@]*@", "//", url or "")


def make_app(db_path, log: LogBuffer | None = None) -> web.Application:
    log = log or LogBuffer()
    d = Dashboard(db_path, log)
    app = web.Application(middlewares=[local_only])

    async def index(_):
        return web.FileResponse(WEB / "index.html")

    async def status(_):
        return web.json_response(d.status())

    async def control(req):
        name, action = req.match_info["name"], req.match_info["action"]
        if name not in ("collector", "triage", "bluesky") or action not in ("start", "stop"):
            raise web.HTTPNotFound()
        body = await req.json() if req.can_read_body else {}
        d.start(name, bool(body.get("direct"))) if action == "start" else d.stop(name)
        return web.json_response(d.status())

    async def candidates(req):
        q = req.query
        try:
            rows = store.candidates(d.db, int(q.get("min") or 0), min(int(q.get("limit") or 200), 1000),
                                    q.get("stage") or None)
        except ValueError:
            raise web.HTTPBadRequest(text="min and limit must be numbers")
        return web.json_response(rows)

    async def label(req):
        body = await req.json()
        try:
            ok = store.set_verdict(d.db, str(body.get("domain", "")).lower(), str(body.get("verdict")),
                                   str(body.get("note", ""))[:2000])
        except sqlite3.IntegrityError:
            raise web.HTTPBadRequest(text="verdict must be new, investigating, confirmed or false-positive")
        if not ok:
            raise web.HTTPNotFound(text="not a stored candidate")
        return web.json_response({"ok": True})

    async def screen(req):
        names = [n.strip() for n in req.query.get("names", "").replace(",", " ").split() if n.strip()][:200]
        return web.json_response([d.screen.check(n) for n in names])

    async def run_backtest(_):
        return web.json_response(backtest.run(offline=True, screen=d.screen))

    async def run_campaign_backtest(_):
        return web.json_response(backtest.campaign_backtest())

    async def set_proxy(req):
        url = str((await req.json()).get("url", "")).strip()
        if url and not re.match(r"^(https?|socks5|socks4)://[^\s/]+(:\d+)?/?$", url):
            raise web.HTTPBadRequest(text="Use a proxy address like socks5://127.0.0.1:40000, http://127.0.0.1:8888 "
                                          "or http://user:password@proxy.example:3128")
        d.set_proxy(url)
        return web.json_response(d.status())

    async def check_proxy(req):
        url = str((await req.json()).get("url", "")).strip() or d.triage.proxy
        if not url:
            raise web.HTTPBadRequest(text="No proxy to check")
        async with Triage.session() as session:
            return web.json_response(await pages.check_proxy(session, url))

    async def related(req):
        return web.json_response(store.related(d.db, req.query.get("domain", "").lower()))

    async def recheck(req):
        domain = str((await req.json()).get("domain", "")).lower()
        if not store.candidates(d.db, registrable=domain, limit=1):
            raise web.HTTPNotFound(text="not a stored candidate")
        activity.add("triage", f"{domain}: re-check requested")
        d.background(f"recheck {domain}", d.triage.check_now(domain))
        return web.json_response({"ok": True})

    async def campaign_list(_):
        return web.json_response(campaigns.campaign_list(d.db))

    async def campaign(req):
        detail = campaigns.campaign_detail(d.db, req.query.get("id", ""))
        if not detail:
            raise web.HTTPNotFound(text="no such campaign")
        return web.json_response(detail)

    async def cluster(_):
        s = campaigns.recluster(d.db)
        activity.add("triage", f"regrouped: {s['in_campaigns']} domains in {s['campaigns']} campaigns ({s['links']} links)")
        return web.json_response(s)

    async def sweep(req):
        text = str((await req.json()).get("text", ""))[:200_000]
        return web.json_response(hunt.sweep(d.db, text))

    async def shares(_):
        return web.json_response(store.share_counts(d.db))

    async def spread_report(req):
        q = req.query
        if q.get("campaign"):
            detail = campaigns.campaign_detail(d.db, q["campaign"])
            domains = [m["registrable"] for m in detail["members"]] if detail else []
        else:
            domains = [x for x in q.get("domain", "").lower().split(",") if x]
        if not domains:
            raise web.HTTPNotFound(text="no such domain or campaign")
        return web.json_response(spread.spread_report(d.db, domains))

    async def get_report(req):
        r = report.load(d.db, req.query.get("target", ""))
        if not r:
            raise web.HTTPNotFound(text="no such campaign or candidate")
        return web.json_response(r)

    async def save_report(req):
        body = await req.json()
        target, md = str(body.get("target", "")), str(body.get("markdown", ""))[:2_000_000]
        if not report.gather(d.db, target):
            raise web.HTTPNotFound(text="no such campaign or candidate")
        report.save(d.db, target, md)
        return web.json_response({"ok": True})

    async def fresh_draft(req):
        g = report.gather(d.db, str((await req.json()).get("target", "")))
        if not g:
            raise web.HTTPNotFound(text="no such campaign or candidate")
        return web.json_response({"markdown": report.draft(g)})

    async def export_report(req):
        try:
            out = exports.export_all(d.db, str((await req.json()).get("target", "")), REPORTS)
        except KeyError:
            raise web.HTTPNotFound(text="no such campaign or candidate")
        activity.add("triage", f"exported report files to {out['folder']}")
        return web.json_response(out)

    async def open_folder(req):
        folder = (REPORTS / str((await req.json()).get("target", ""))).resolve()
        if REPORTS.resolve() not in folder.parents or not folder.is_dir():
            raise web.HTTPNotFound(text="export the files first")
        import subprocess
        subprocess.run(["open", str(folder)], check=False)  # macOS Finder
        return web.json_response({"ok": True})

    async def disclosure(req):
        g = report.gather(d.db, req.query.get("target", ""))
        if not g:
            raise web.HTTPNotFound(text="no such campaign or candidate")
        out = []
        async with Triage.session() as session:
            for m in g["members"]:
                if not disclose.status(d.db, m["registrable"])["contacts"]:
                    disclose.save_contacts(d.db, m["registrable"], await disclose.contacts(session, m))
                s = disclose.status(d.db, m["registrable"])
                out.append({"domain": m["registrable"], **s,
                            "messages": {c["target"]: disclose.message(c["target"], m)
                                         for c in s["contacts"] if c["target"] != "safebrowsing"}})
        return web.json_response(out)

    async def disclosure_sent(req):
        body = await req.json()
        if not disclose.mark_sent(d.db, str(body.get("domain", "")).lower(), str(body.get("target", ""))):
            raise web.HTTPBadRequest(text="unknown contact, or already marked sent")
        activity.add("triage", f"{body['domain']}: report to the {body['target']} marked sent")
        return web.json_response({"ok": True})

    async def disclosure_check(req):
        g = report.gather(d.db, str((await req.json()).get("target", "")))
        if not g:
            raise web.HTTPNotFound(text="no such campaign or candidate")
        async with Triage.session() as session:
            for m in g["members"]:
                disclose.record_check(d.db, m["registrable"], *await disclose.check(session, m["registrable"]))
        return web.json_response({"ok": True})

    async def watch_takedowns():
        """Hourly: is each reported domain still up? Says so in the Live feed when one goes down."""
        while True:
            try:
                async with Triage.session() as session:
                    for dom in disclose.due(d.db):
                        up, why = await disclose.check(session, dom)
                        disclose.record_check(d.db, dom, up, why)
                        if not up:
                            h = disclose.status(d.db, dom)["hours_to_takedown"]
                            activity.add("triage", f"{dom} is down ({why})" + (f", {h} hours after it was reported" if h is not None else ""))
            except Exception as e:  # a failed check is retried next hour
                activity.add("error", f"takedown check: {type(e).__name__}: {e}"[:200])
            await asyncio.sleep(CHECK_EVERY)

    async def startup(_):
        d.background("takedown-watch", watch_takedowns())

    async def cleanup(_):
        for name in list(d.tasks):
            d.stop(name)

    app.router.add_get("/", index)
    app.router.add_get("/api/status", status)
    app.router.add_post("/api/proxy", set_proxy)
    app.router.add_post("/api/proxy/check", check_proxy)  # before the generic /api/{name}/{action}
    app.router.add_get("/api/related", related)
    app.router.add_post("/api/recheck", recheck)
    app.router.add_post("/api/sweep", sweep)
    app.router.add_get("/api/report", get_report)
    app.router.add_post("/api/report", save_report)
    app.router.add_post("/api/report/draft", fresh_draft)
    app.router.add_post("/api/report/export", export_report)
    app.router.add_post("/api/report/open", open_folder)
    app.router.add_get("/api/disclosure", disclosure)
    app.router.add_post("/api/disclosure/sent", disclosure_sent)
    app.router.add_post("/api/disclosure/check", disclosure_check)
    app.router.add_get("/api/shares", shares)
    app.router.add_get("/api/spread", spread_report)
    app.router.add_get("/api/campaigns", campaign_list)
    app.router.add_get("/api/campaign", campaign)
    app.router.add_post("/api/cluster", cluster)
    app.router.add_post("/api/{name}/{action}", control)
    app.router.add_get("/api/candidates", candidates)
    app.router.add_post("/api/label", label)
    app.router.add_get("/api/screen", screen)
    app.router.add_get("/api/backtest", run_backtest)
    app.router.add_get("/api/backtest/campaigns", run_campaign_backtest)
    app.on_startup.append(startup)
    app.on_cleanup.append(cleanup)
    return app


def serve(db_path, port: int = 8080, open_browser: bool = True) -> None:
    log = LogBuffer()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    logging.getLogger().addHandler(log)
    app = make_app(db_path, log)
    url = f"http://127.0.0.1:{port}/"

    async def opened(_):
        if open_browser:
            import webbrowser
            webbrowser.open(url)
    app.on_startup.append(opened)
    print(f"FACADE dashboard: {url}  (Ctrl+C to stop)")
    web.run_app(app, host="127.0.0.1", port=port, print=None, access_log=None)  # the page polls every 2 s


def start_in_thread(db_path) -> tuple[str, "asyncio.AbstractEventLoop", web.AppRunner]:
    """Runs the dashboard server on a free local port in a background thread; returns its URL."""
    import threading
    log = LogBuffer()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    logging.getLogger().addHandler(log)
    loop = asyncio.new_event_loop()
    ready = threading.Event()
    holder = {}

    def serve():
        asyncio.set_event_loop(loop)
        # Built here: a SQLite connection may only be used on the thread that opened it.
        runner = holder["runner"] = web.AppRunner(make_app(db_path, log), access_log=None)
        loop.run_until_complete(runner.setup())
        loop.run_until_complete(web.TCPSite(runner, "127.0.0.1", 0).start())
        ready.set()
        loop.run_forever()
    threading.Thread(target=serve, daemon=True, name="facade-server").start()
    if not ready.wait(15):
        raise RuntimeError("the dashboard server did not start")
    runner = holder["runner"]
    host, port = runner.addresses[0][:2]
    return f"http://{host}:{port}/", loop, runner


def desktop(db_path) -> None:
    """The dashboard in its own window, as in ANTA. Closing the window stops collector, triage and Bluesky."""
    import webview  # optional: uv sync --extra desktop
    url, loop, runner = start_in_thread(db_path)
    webview.create_window("FACADE", url, width=1440, height=900, min_size=(900, 600))
    webview.start()
    asyncio.run_coroutine_threadsafe(runner.cleanup(), loop).result(timeout=15)
