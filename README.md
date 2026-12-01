# FACADE: Fake-outlet Campaign Analysis & Detection Engine

Finds fake copies of news outlets and government sites as they are set up, from Certificate Transparency logs and new domain registrations.

**Status: phase 7 (catch more, easier to use).** The collector follows every current CT log (classic RFC 6962 and tiled [static-ct-api](https://c2sp.org/static-ct-api) logs), screens each certificate's names and stores candidates in SQLite. Triage checks DNS, registration (RDAP) and hosting network, fetches the page twice (direct, and as a visitor from Facebook) through a proxy, compares it with the real outlet's page, and gives a total score. Campaigns link candidates that share rare infrastructure. The Bluesky watcher finds public posts linking to candidates and scores coordination between the accounts that share them. Each campaign or domain becomes an editable intelligence report with STIX, MISP, CSV and blocklist exports, and a disclosure tracker times takedowns. Phase 7 adds made-up outlets (CopyCop-style "DC Weekly" names), seeds and pivots from public reporting, public Telegram channels, a copied-article diff, screenshots and Wayback Machine copies, a Run switch with triage that starts itself, a Review queue with keyboard shortcuts, a 24-hour summary, desktop notifications and a demo campaign. Meta's Ad Library and Mastodon still need accounts.

### Desktop app and dashboard

```bash
make setup      # first time only
make launcher   # builds dist/FACADE.app: double-click it, or drag it to Applications or the Dock
make desktop    # the same window, started from the Terminal
make app        # the dashboard in your browser instead (http://127.0.0.1:8080/; Ctrl+C to stop)
make demo       # the dashboard on a made-up campaign (demo.db), to see every screen before a real hit
```

The desktop window (pywebview, as in ANTA; installed with `uv sync --extra desktop`) and the browser dashboard are the same app on the project's `facade.db`. Closing the window stops the collector, triage and Bluesky. Keep the project outside Downloads, Desktop and Documents: macOS blocks a newly made app like FACADE.app from reading inside those folders, so the launcher would fail to start.

From it you can:
- press **Run** to start the collector, Bluesky and Telegram together (or each on its own), and set the proxy (with a check that it really hides your address). While the collector runs, triage starts by itself whenever new candidates arrive, highest name scores first;
- work through **Review**: the short list worth your eyes (analyst stage, campaigns of three or more, new made-up outlets, seeds and pivots, newly registered domains scoring 40+), with keys **j**/**k** to move, **Enter** to open, **c** confirmed, **f** false positive, **i** investigating, **s** skip;
- find every confirmed domain under **Confirmed**: confirming one writes its report files and drafts an email to each contact at once, and each row shows how many reports are sent and whether the site is down;
- watch the **Live** tab: a summary of the last 24 hours, every hit, triage step and share as it happens, each CT log's progress and errors, and a sample of the names going by. A macOS notification announces each domain that reaches the analyst stage, and each takedown;
- browse **Candidates** by stage; the details pane explains the stage, shows a score bar (name, registration, copied page, behaviour, against the analyst line at 60), every evidence line, the certificate, infrastructure and page, related candidates, campaign and shares, with safe lookup links, re-check, copy defanged and verdicts with notes;
- keep **evidence**: a screenshot (your installed Chrome, headless, through the proxy, JavaScript off, a throwaway profile), a Wayback Machine copy (on your click only, since it publishes the address), and a paragraph-by-paragraph diff of a suspect article against the real outlet's article at the same path (or one you give), with rewritten words highlighted;
- explore **Campaigns** (graph, why-linked evidence, hunting queries, history) and **Spread** (rhythm chart, coordinated networks, accounts, posts);
- **Hunt**: paste indicators from someone else's report, defanged or not (domains, URLs, addresses, tracking IDs, icon hashes), and see which FACADE has seen and where; **Add as seeds** makes them candidates and pivots to related domains (below);
- jump anywhere with the command bar (**Ctrl+K** or ⌘K): a domain opens its candidate, `FCD-2026-001` its campaign, anything else goes to Hunt;
- press **?** on any pane for a plain-language note on what it shows;
- run the backtests, screen names by hand and read the log.

Triage stops once every candidate is checked and starts again when new ones arrive (while the collector runs). `waiting-for-proxy` never finishes on its own: give it a proxy (below) and those candidates are checked on the next run. The app only answers on this machine (127.0.0.1) and refuses requests from other websites: every `/api/` call, reads included, needs a header only the dashboard's own page sends.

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
uv run python -m facade triage                                    # stops when every candidate is checked
uv run python -m facade candidates --stage analyst                # what needs your review
uv run python -m facade label lemonde.ltd confirmed --note "cloned homepage, fake article"
uv run python -m facade precision                                 # stage counts and precision on your labels
uv run python -m facade sweep report.txt                          # which indicators from a report FACADE has seen
uv run python -m facade seed report.txt --source "DFRLab, 2026-11-20"   # add as seeds, triage, pivot, link
uv run python -m facade demo                                      # the dashboard on a made-up campaign
uv run python -m facade labeler check                             # is the Bluesky labeler live? (setup below)
```

### Proxy: Cloudflare WARP

Suspect pages are fetched only through a proxy, so the people running a fake site never see your own address. FACADE uses, in order: the proxy entered in the dashboard, `HTTPS_PROXY`, or [Cloudflare WARP](https://one.one.one.one/) in proxy mode, which it finds by itself on `127.0.0.1:40000`. WARP was chosen over Tor because sites behind Cloudflare let it through and it is one fast hop; Tor exits are often blocked and slow. A fake site controls its own DNS and redirects, so every suspect request and redirect must go to a public address: names that resolve to this machine, the local network or cloud metadata addresses are refused, and the screenshot browser sends even localhost through the proxy.

One-time WARP setup (the installer asks for your Mac password; `registration new` asks you to accept Cloudflare's terms):

```bash
brew install --cask cloudflare-warp
warp-cli registration new
warp-cli mode proxy
warp-cli connect
```

Then use **Check it hides my address** in the dashboard. In proxy mode only programs that use the proxy go through WARP; the rest of your Mac is unchanged. SOCKS5 and HTTP proxies both work. To try the proxy path without WARP, `python tests/socks5.py 40000` runs a throwaway SOCKS5 server on WARP's port; the dashboard picks it up, and its check correctly reports that it does not hide your address (it runs on your own Mac). Don't triage through it.

### Triage

Without a proxy, candidates wait in `waiting-for-proxy`; `--direct` fetches from your own address on purpose. It checks 32 candidates at a time; registration lookups go straight to each registry's RDAP server (from IANA's bootstrap list), at most 4 at a time per server, with one retry after a 429. DNS, RDAP and the real outlets' pages are always fetched directly. Pages are read as HTML only: no JavaScript runs, so redirects done in JavaScript are not followed.

| Stage | Meaning | Checked again |
|---|---|---|
| no-dns | Does not resolve yet | after 6 hours |
| owned | Same name servers as the real outlet, registered through a brand-protection registrar (MarkMonitor, CSC, Com Laude…), or every visit (direct and from Facebook) ends on the outlet's own site | |
| established | Registered over a year before its certificate and doesn't copy the real outlet's page (or a made-up-outlet name that old) | |
| unrelated | The page is not a news or government site and doesn't name the outlet: a shop or firm with the same word | |
| waiting-for-proxy | Resolves; page not fetched because there is no proxy | on the first run with a proxy |
| fetch-failed | Page could not be loaded | after 6 hours |
| parked | For-sale, parked or empty page, or one that sends you to a domain marketplace (Sedo, HugeDomains, Atom…) | |
| compared | Compared with the real outlet; total under 60 | |
| analyst | Total 60 or more: review it and `label` it | |

The total adds the name score (up to 30), registration shortly before the certificate (6 or 10), likeness to the real outlet's page (up to 35: style classes, page structure, shared text, same icon, outlet name in the title) and behavior (up to 10: cloaking, redirects through other domains). The page itself counts too: looking like a news site (two of: `<article>` or `<time>` tags, `og:type` article, schema.org news types, ten or more article links) adds 10; a domain under 30 days old that already shows 20 or more articles adds 10; an AI chatbot's instructions or refusal left in the text ("as an AI language model", "rewrite this article in a conservative tone", as CopyCop's sites published) adds 25. A page that is none of news, government or the outlet's name is `unrelated`, and a site registered over a year earlier that doesn't copy the real outlet is `established`. Certificates that also cover a domain the outlet owns are skipped at collection.

Defensive registrations were the biggest source of noise: on 26 Nov 2026 all 6 domains at the analyst stage (bbggov.com/.us/.mobi, abcnews.co, foxnews.pay, fox-news.top) simply forwarded to the real outlet. They are `owned` now; a clone that cloaks (showing Facebook visitors something else) is not, because both visits must end on the outlet's site. Page bodies are read to the end: before 26 Nov a slow page through the proxy could be cut short, which skewed page likeness and icon hashes.

Phase 2 is done when at least half of what reaches `analyst` is a real impersonation over a week you label. That needs a proxy and a week of review.

### Collector throughput

The collector starts each log at its current end and keeps its place per log in `facade.db`. Parsing certificates and screening names runs in worker processes (one per spare core, up to 8); the main process only downloads and saves. While a log is behind it downloads several batches at once, one more each round, up to 16; a 429 halves that and FACADE waits as long as the log's `Retry-After` asks.

Measured on 23 Nov 2026 (10-core Mac, 37 logs, catching up on a 30-minute backlog): **16,200–16,900 certificates a second** with one process at ~95% CPU before, **42,800–47,600** after, on about 3 cores. At the head of the logs the rate is simply how fast certificates are issued, about 2,500–3,500 a second. Geomys's logs still answer 429 to single requests while catching up; every certificate is also in another log. Following every log uses a lot of bandwidth; `--logs` can trim that.

### Campaigns

```bash
uv run python -m facade cluster                   # relink everything (also runs after every triage run)
uv run python -m facade campaigns                 # list
uv run python -m facade campaigns FCD-2026-001    # members, why each pair is linked, hunting queries, history
uv run python -m facade backtest --campaigns      # the DOJ domains on certificate history alone
```

Triage records each site's fingerprints: addresses, name servers, network, registrar and registration day, first-certificate day and issuer, tracking and ad IDs (Google Analytics and Tag Manager, AdSense, Yandex Metrika, Facebook Pixel), site icon hash, a hash of the page template, and domains it redirects through. Two domains are linked when the values they share add up to 3 or more. Each value counts by its kind and by how rare it is among all candidates (capped, so one weak kind of evidence is never enough alone):

| Kind | Weight | Why |
|---|---:|---|
| same certificate | 2.0 | one certificate names both |
| tracking or ad ID | 1.5 | one analytics or ad account runs both |
| redirect through the same domain | 1.2 | |
| address, name servers | 1.0 | |
| first certificate the same day, same issuer | 0.8 | set up in one batch |
| page template, site icon | 0.6 | also true of two clones of one outlet |
| registered the same day, same registrar | 0.5 | |
| renewal certificate the same day, same issuer | 0.3 | renewed by one machine; counts only if at least half the smaller domain's renewal days coincide, and adds at most 1.5 |
| network, registrar | 0.2 | |

Values on more than 10% of candidates (or 25) are ignored, and so are big CDNs (including Alibaba's), parking services (GoDaddy, Team Internet, Sedo, Bodis, Above.com), registrars' and hosts' default name servers (GoDaddy, Namecheap, Dynadot, Network Solutions, STRATO, Vercel, Loopia, Spaceship, WEDOS, HugeDomains…) and anything shown by a page that isn't the owner's: parked and marketplace pages, and CDN error pages (Cloudflare's 522 page has one template everywhere). A link made only of coincidences (first-certificate day, registrar, network) never counts: free CAs issue millions of certificates a day. Triaging 1,500 candidates on 26 Nov 2026 first formed 109 campaigns, nearly all from those platforms; with these rules the backtest is unchanged (3 of 31 seized domains linked, 0 false links in the control group). Linked domains form a campaign with a stable ID (FCD-2026-001) that survives regrouping; growth, merges, splits and dissolving are recorded. Each campaign gets hunting queries (urlscan.io searches for its addresses, icon hash, tracking IDs and members) that find more of its infrastructure without visiting the sites.

**Campaign backtest.** The seized domains no longer show their old hosting, and urlscan.io has no public history for them, so the only historical evidence is their certificates on crt.sh (31 of 32 domains, 1,627 certificates, before the seizure only). A control group of 40 unrelated lookalike domains from the live runs (crt.sh histories in `data/crtsh_background.json`) checks how often links form by chance.

- First version: 8 of 31 seized domains in 3 campaigns, but the control group formed 103 false links. Busy domains with hundreds of certificates share some renewal days with any other busy domain.
- Now (renewal days count only when most of them coincide): **the control group forms 0 links**, and 3 of 31 seized domains link into one campaign: bild.work, sueddeutsche.co and tagesspiegel.co (first certificate the same day, renewals together).

More batches are visible by eye (domains whose first certificate came the same day), but one shared day is deliberately not enough evidence alone. Certificate history alone cannot meet the design's target of recovering the set from three seeds; that needs the hosting, name-server and tracker data FACADE now records for live sites.

### Made-up outlets

Recent operations rarely copy a famous outlet's name: CopyCop and Storm-1516 invent local-sounding outlets ("DC Weekly", "Chicago Chronicle", "The London Herald"). The screen now flags names built from a place (`data/places.txt`: US states and cities, countries, world capitals) and news words (times, herald, chronicle, gazette, weekly…), such as `dcweekly.org`, `thelondonchronicle.com` and `times-of-london.net`, at 15 points. A watched outlet's name always wins. Real outlets like `texastribune.org` match too, so triage marks one `established` when it was registered over a year before its certificate; new ones carry on, and several on shared infrastructure form a campaign. In a 90-second sample of live CT (480,000 names) the rule added 4 names, about as many as the lookalike rules.

### Seeds and pivots

Paste a list from public reporting (Hunt → **Add as seeds**, or `facade seed`) and FACADE adds each domain as a candidate (30 points, citing the source), triages it, then pivots: other names on its certificates (crt.sh), pages on its non-CDN addresses now and in past scans, with its site icon or tracking IDs (urlscan.io's public search, no key). Addresses, icon hashes and tracking IDs pasted directly are searched too. Every domain found becomes a candidate saying where it came from (20 points), is triaged, and campaign linking decides what actually belongs together. urlscan's keyless search allows only a few queries a minute, so a long list takes a while.

### Spread: who shares the sites

```bash
uv run python -m facade spread                    # watch Bluesky (runs until Ctrl+C; resumes where it stopped)
uv run python -m facade shares                    # domains that were shared, with post and account counts
uv run python -m facade shares lemonde.ltd        # posts, accounts and coordination for a domain
uv run python -m facade shares FCD-2026-001       # the same for a whole campaign
```

The watcher reads Bluesky's public Jetstream feed (no account needed; about 45 posts a second, 9 with links) and keeps every post that links to a candidate domain, in its text or a link card, including quote posts. Links through URL shorteners (bit.ly, buff.ly, dlvr.it and others) are expanded by asking the shortener where they lead; the target site is never requested. For each account that shares one, its public profile is looked up: handle, creation date, followers.

**Coordination.** Two accounts are linked when they post the same link within 60 seconds of each other at least twice, or post near-identical text at least twice. Accounts created within a week of each other strengthen the link, and accounts under 30 days old at their first share are flagged. Linked accounts form a sharing network. The dashboard's **Spread** tab draws a rhythm chart: one row per account, time across, and shaded stripes where accounts posted the same link within a minute.

**Telegram.** Until you list your own channels under Spread (`@name` or `t.me/name`), it watches eight large public Russian state-media and war-blogger channels (`telegram.STARTER`). Once started, every 5 minutes each channel's public web preview (`t.me/s/<channel>`, no account) is read, and posts linking to candidates go into the same table as Bluesky posts, so share counts, spread reports and coordination cover both.

Only public posts that link to candidates are stored, with the minimum needed to analyse them. Meta's Ad Library and Mastodon need your own accounts (Mastodon's big instances now require sign-in even for public timelines) and are not connected yet.

**Calibration on real traffic.** A 25-minute run on 25 Nov 2026 watched 20 major news sites (legitimate traffic only) in a throwaway database, deleted afterwards: 371 posts from 292 accounts, all profiles looked up. The first rule flagged one pair: two people who shared the same article with the text a site's share button fills in (headline plus link), four seconds apart. That pattern is common, since 54 of the 371 posts (15%) just repeated the headline, so near-identical text now has to repeat, like co-sharing. After that change: **0 of 292 accounts flagged.** Detection is tested on synthetic coordinated traffic only; no real campaign's sharing has been captured yet.

### Reports and disclosure

```bash
uv run python -m facade report FCD-2026-001            # the saved report, else a fresh draft (Markdown)
uv run python -m facade report FCD-2026-001 --export   # also write it with STIX, MISP, CSV and a blocklist to reports/
uv run python -m facade report lemonde.ltd             # a single domain works too
```

In the app, **Write report** on a campaign or candidate opens the **Report** tab. The draft follows finished-intelligence form: bottom line up front; key judgments in the US intelligence community's estimative language (ICD 203) with a stated confidence derived from the evidence (analyst verdicts, scores, how the domains are linked, coordinated sharing); alternative explanations; evidence (domains, why they scored, why they are linked, timeline, spread); tactics; defanged indicators; gaps; method. It is marked TLP:AMBER and DRAFT until you change it, and never attributes the activity to a named actor. Edit it in place and Save; **Fresh draft** rebuilds it from current evidence (asking before replacing unsaved edits).

Tactics are listed only when their evidence is present, with IDs checked against the [DISARM framework](https://github.com/DISARMFoundation/DISARMframeworks) and MITRE ATT&CK: T0098.001 Create Inauthentic News Sites, T0097.202 News Outlet Persona, T0143.003 Impersonated Persona, T0149.003 Lookalike Domain, T0149.004 Redirecting Domain Asset, T0119 Cross-Posting, T0150.008 Bulk Created Asset; T1583.001 Acquire Infrastructure: Domains, T1608.005 Stage Capabilities: Link Target, T1585.001 Establish Accounts: Social Media Accounts.

**Export files** writes to `reports/<campaign or domain>/` (git ignores it, so live indicators stay private until disclosed): `report.md`, `stix.json` (STIX 2.1, validated in the tests with the official `stix2` library, stable IDs), `misp.json` (a MISP event), `indicators.csv` (defanged) and `blocklist.rpz` (a DNS response-policy zone). Every live domain, address and URL is defanged everywhere in the report and CSV; CDN and parking addresses are left out of the indicators so a blocklist can't hit innocent sites.

The **Disclosure** pane finds, for each domain: the registrar's abuse contact (RDAP), the hosting provider's (RDAP for the address), the impersonated outlet's security contact (CISA's list for .gov, `security.txt` for news outlets), and a Google Safe Browsing report link. FACADE drafts each message (defanged, with the evidence, signed with the name you give under Confirmed) as soon as you confirm the domain, and sends nothing on its own: **Send** opens the finished email in your mail app and marks it sent (or copy it and press Mark sent).

**Send all** (under Confirmed) sends every prepared, unsent email at once through your Gmail, from the name you choose, and signs each one with it. It first shows the full list of recipients and sends only after you confirm. Each email is marked sent; any Gmail refuses stay unsent, with the reason shown. Set it up once:

```bash
uv run python -m facade mail setup --from you@gmail.com --name Darwin
```

Gmail needs an app password for this: turn on 2-Step Verification, then make one at https://myaccount.google.com/apppasswords. You type it into the terminal. FACADE checks it with Gmail, then keeps it in your macOS Keychain, never in a file or the database. Only contacts that are plain email addresses of confirmed domains are ever sent to. While the app runs, every reported domain is checked hourly without visiting it: a registry hold or no longer resolving counts as down, and the hours from the first report to takedown are recorded and announced in the Live feed.

Reports list preserved copies (Wayback Machine links and screenshots) under Evidence.

The design's goal for this phase (one report published, abuse reports sent, takedowns timed) needs a real, confirmed campaign; the tools are ready for it.

### Bluesky labeler: warnings where people read

FACADE can run a [Bluesky labeler](https://docs.bsky.app/docs/advanced-guides/moderation): anyone who subscribes to it in the Bluesky app sees a **"Links to a fake news site"** warning on posts that link to a domain you confirmed. Only confirmed domains are labeled, so a person checked each one. Changing a verdict away from confirmed withdraws its labels within seconds (a negation label). Posts are labeled, not the accounts that shared them: sharing a fake doesn't mean the poster knew.

```bash
# once: use a separate Bluesky account for the labeler, and a public https address that reaches port 8090
uv run python -m facade labeler setup --handle facade-labels.bsky.social --endpoint https://labels.example.com  # handle or email
uv run python -m facade labeler check        # each step Bluesky needs, checked from outside; all "ok" means live
uv run python -m facade labeler serve        # only without the app: the app serves the labeler on 8090 by itself
```

Labels cover older posts too. On confirm, and each time the app starts, FACADE searches Bluesky (`app.bsky.feed.searchPosts`, no login) for the newest 500 posts linking to each confirmed domain. Those go into the same posts table as the live feed, so spread reports gain them as well. The **Confirmed** tab shows the labeler's state and, for each domain, its Bluesky posts and how many carry the label.

`setup` makes a signing key and keeps it in your macOS login Keychain: encrypted, unlocked only by your Mac login, and never a file that could be copied, backed up or committed. (Off a Mac, such as on a Linux server, it's `labeler-key.pem` next to the database, readable only by you and ignored by git. A key file from before is moved into the Keychain and deleted.) It publishes the label's definition on the account, and adds the key and endpoint to the account's identity (DID document). You type the password and the emailed confirmation code into the terminal; nothing is stored. Once set up, the app (or `serve`) signs a label for each new matching post every 10 seconds and answers Bluesky's two read-only label endpoints, `queryLabels` and `subscribeLabels`, on 127.0.0.1. None of the dashboard is reachable through it.

Bluesky must reach `serve` at the same https address every time, because it's written into the account's identity; changing it means running `setup` again. Use a [Cloudflare named tunnel](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/) on a domain you own, or a small server. A quick tunnel's random address changes on every restart. Expose only port 8090, never the dashboard's 8080. The public side only reads labels, refuses bad cursors and allows 50 open streams.

**If the key may have leaked**, run `setup --new-key`. The new key is saved only once Bluesky has accepted it, so a failed run leaves the working key in place, and Bluesky stops accepting the old one. `setup` needs the account's main password, because Bluesky doesn't let app passwords change an identity.

Label encoding and signatures are checked against the atproto Python SDK (DAG-CBOR, low-S secp256k1).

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
| 12 | “gov” followed by an agency name: evidence only, since it is common gov-tech naming | govcapital.com |
| 12 | Two-letter outlet names (fr, dw, nv, zn) on another domain: evidence only | fr.net |
| 12 | Outlets marked `common` (Focus, Forward, Le Point…): name plus words or a typo is evidence only; an exact copy still scores 30 | focus-studio.de |
| 15 | A made-up outlet: a place plus news words, when no watched outlet matches | dcweekly.org, thelondonchronicle.com |

Domains the outlet or agency owns score 0, and so do security proxies that rewrite every site to `<site>.mcas.ms` (Microsoft Defender for Cloud Apps). A real domain inside a subdomain must be that domain: `justice.gov.uk.example.com` holds the UK's justice.gov.uk, not justice.gov. The rules were tightened after two live runs, where plain-word agency names, outlet names that are ordinary words, two-letter names and gov-tech names caused most false alarms; those examples are now tests. On the 94 distinct names the live runs flagged, the second round cut what passes from 94 to 34, with backtest recall unchanged at 12/12.

## Data

- `data/watchlist.csv`: 83 news outlets in Germany, France, the US and Ukraine. `labels` overrides the name taken from the domain (abcnews.go.com → abcnews). `common` marks outlets whose name is an ordinary word, or one letter from one (t-online / online).
- `data/places.txt`: places for the made-up outlet rule, lowercase and without spaces (`newyork`).
- `data/dotgov-federal.csv`: CISA's list of federal .gov domains ([cisagov/dotgov-data](https://github.com/cisagov/dotgov-data)).
- `data/ground_truth.csv`: the 32 domains in the DOJ's 4 September 2024 Doppelganger seizure, as tabled by [CircleID](https://circleid.com/posts/a-dns-investigation-of-the-32-doppelganger-websites-seized-by-the-u.s-government) (list credited to The Hacker News). Not yet checked against the [affidavit](https://www.justice.gov/d9/2024-09/doppelganger_affidavit_9.4.24.pdf). `imitates_domain` is blank for sites with their own brand.
- `data/crtsh.json`: every certificate crt.sh lists for the ground-truth domains (issuer, issue date, names), cached so the backtests rerun offline.
- `data/crtsh_background.json`: the same for unrelated lookalike domains from the live runs, the control group for the campaign backtest.

"Days early" in the backtest counts from the first certificate (2022 or later, before the seizure) to the DOJ seizure date, not to the first public report about each domain. Most of these were reported earlier, so the true lead time is shorter. With crt.sh data for 31 of 32 domains, the median for the 12 caught impersonations is 668 days.
