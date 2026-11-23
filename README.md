# FACADE: Fake-outlet Campaign Analysis & Detection Engine

Finds fake copies of news outlets and government sites as they are set up, from Certificate Transparency logs and new domain registrations.

**Status: phase 1 (live collector).** The collector follows every current CT log (classic RFC 6962 and tiled [static-ct-api](https://c2sp.org/static-ct-api) logs), screens each certificate's names and stores candidates in SQLite. Enrichment, page capture and the app come next.

```bash
make setup      # Python 3.12 env via uv
make test
make backtest   # recall and lead time on the 32 domains the DOJ seized from Doppelganger
uv run python -m facade screen washingtonpost.pm fox-news.top     # JSON line per name, with evidence
uv run python -m facade backtest --background domains.txt         # also count false alarms on ordinary names
uv run python -m facade collect                                   # runs until Ctrl+C; resumes where it stopped
uv run python -m facade collect --logs Willow Nimbus              # only some logs
uv run python -m facade candidates --min 20 --limit 20            # newest candidates as JSON lines
```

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
