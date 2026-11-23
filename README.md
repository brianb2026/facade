# FACADE: Fake-outlet Campaign Analysis & Detection Engine

Finds fake copies of news outlets and government sites as they are set up, from Certificate Transparency logs and new domain registrations.

**Status: phase 2 (triage).** The collector follows every current CT log (classic RFC 6962 and tiled [static-ct-api](https://c2sp.org/static-ct-api) logs), screens each certificate's names and stores candidates in SQLite. Triage then checks DNS, registration (RDAP) and hosting network, fetches the page twice (direct, and as a visitor from Facebook), compares it with the real outlet's page, and gives a total score. Campaign clustering and the app come next.

### Dashboard

```bash
make setup      # first time only
make app        # opens http://127.0.0.1:8080/ in your browser; Ctrl+C in the Terminal to stop
```

From the dashboard you can:
- start and stop the collector and triage, and set the proxy (with a check that it really hides your address);
- watch the **Live** tab: every hit, every triage step, each CT log's progress and errors, and a sample of the names going by;
- browse candidates by stage; the details pane explains the stage, lists every evidence line, the certificate, infrastructure and page, other candidates on the same address or name servers, and safe lookup links (crt.sh, urlscan, VirusTotal, RDAP); re-check a candidate on demand, copy it defanged, and set a verdict with a note;
- run the backtest, screen names by hand and read the log.

`waiting-for-proxy` never finishes on its own: set a proxy (or allow direct fetching) and those candidates are checked on triage's next pass. Social media watching (Bluesky, Telegram) is phase 4 and not built yet. It only answers on this machine (127.0.0.1) and refuses requests from other websites. `uv run python -m facade app --db other.db --port 8081` uses another database or port.

### Command line

```bash
make setup      # Python 3.12 env via uv
make test
make backtest   # recall and lead time on the 32 domains the DOJ seized from Doppelganger
uv run python -m facade screen washingtonpost.pm fox-news.top     # JSON line per name, with evidence
uv run python -m facade backtest --background domains.txt         # also count false alarms on ordinary names
uv run python -m facade collect                                   # runs until Ctrl+C; resumes where it stopped
uv run python -m facade collect --logs Willow Nimbus              # only some logs
uv run python -m facade candidates --min 20 --limit 20            # newest candidates as JSON lines
HTTPS_PROXY=http://127.0.0.1:8888 uv run python -m facade triage  # runs until Ctrl+C; --once for one pass
uv run python -m facade candidates --stage analyst                # what needs your review
uv run python -m facade label lemonde.ltd confirmed --note "cloned homepage, fake article"
uv run python -m facade precision                                 # stage counts and precision on your labels
```

### Triage

Suspect pages are fetched only through the HTTP proxy in `HTTPS_PROXY` (a VPN's or a server's), so the people running a fake site never see your own address. Without one, candidates wait in `waiting-for-proxy`; `--direct` overrides this on purpose. DNS, RDAP and the real outlets' pages are always fetched directly. Pages are read as HTML only: no JavaScript runs, so redirects done in JavaScript are not followed.

| Stage | Meaning | Checked again |
|---|---|---|
| no-dns | Does not resolve yet | after 6 hours |
| owned | Same name servers as the real outlet | |
| waiting-for-proxy | Resolves; page not fetched because no proxy is set | after 6 hours |
| fetch-failed | Page could not be loaded | after 6 hours |
| parked | For-sale or empty page | |
| compared | Compared with the real outlet; total under 60 | |
| analyst | Total 60 or more: review it and `label` it | |

The total adds the name score (up to 30), registration shortly before the certificate (6 or 10), likeness to the real outlet's page (up to 35: style classes, page structure, shared text, same icon, outlet name in the title) and behavior (up to 10: cloaking, redirects through other domains). Certificates that also cover a domain the outlet owns are skipped at collection.

Phase 2 is done when at least half of what reaches `analyst` is a real impersonation over a week you label. That needs a proxy and a week of review.

The collector starts each log at its current end, keeps its place per log in `facade.db`, and backs off when a log rate-limits it. A 3-minute run on 23 Nov 2026 read 37 logs at about 2,500–3,500 certificates a second and stored 6 candidates, roughly 3,000 a day. Following every log uses a lot of bandwidth; since each certificate is in at least two logs from different operators, `--logs` can trim that.

## How the name screen scores

Each rule that fires is a line of evidence. The score is the strongest line; 15 or more passes to the next stage.

| Points | Rule | Example |
|---:|---|---|
| 30 | Same name on a different domain | washingtonpost.pm |
| 30 | Same name in lookalike characters (digit swaps only for names of 6+ letters) | spіegel.ltd (Cyrillic і) |
| 28 | Same name with different hyphens | fox-news.top |
| 25 | Agency name with "gov" added | irs-gov.com |
| 22 | One-character typo (names of 6+ letters) | washingtonpots.com |
| 20 | Real domain used as a subdomain | lemonde.fr.news-today.com, irs.gov.refund-check.com |
| 18 | Outlet name as whole hyphenated words (5+ letters) | pravda-ua.com |
| 12 | Two-character typo (names of 8+ letters): evidence only | |
| 12 | Agency name alone on another domain or as a typo: evidence only, since many are plain words (energy.gov) | |

Domains the outlet or agency owns score 0. The rules were tightened after a live run, where plain-word agency names and outlet names inside other words caused most false alarms; those examples are now tests.

## Data

- `data/watchlist.csv`: 83 news outlets in Germany, France, the US and Ukraine. `labels` overrides the name taken from the domain (abcnews.go.com → abcnews).
- `data/dotgov-federal.csv`: CISA's list of federal .gov domains ([cisagov/dotgov-data](https://github.com/cisagov/dotgov-data)).
- `data/ground_truth.csv`: the 32 domains in the DOJ's 4 September 2024 Doppelganger seizure, as tabled by [CircleID](https://circleid.com/posts/a-dns-investigation-of-the-32-doppelganger-websites-seized-by-the-u.s-government) (list credited to The Hacker News). Not yet checked against the [affidavit](https://www.justice.gov/d9/2024-09/doppelganger_affidavit_9.4.24.pdf). `imitates_domain` is blank for sites with their own brand.
- `data/crtsh_first_seen.json`: each ground-truth domain's earliest CT log entry from crt.sh, cached so the backtest reruns offline.

"Days early" in the backtest counts from the first certificate to the DOJ seizure date, not to the first public report about each domain. Most of these were reported earlier, so the true lead time is shorter.
