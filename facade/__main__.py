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
    k.add_argument("--min", type=int, default=0, help="minimum score")
    k.add_argument("--limit", type=int, default=50)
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
    else:
        for row in store.candidates(store.connect(a.db), a.min, a.limit):
            print(json.dumps(row, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
