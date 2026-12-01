> [!NOTE]
> **This is a fork of [bucket-stream](https://github.com/eth0izzle/bucket-stream) by [eth0izzle](https://github.com/eth0izzle) (Paul).**
> The original project is no longer maintained — per the author's own notice upstream, who can be reached at `paul@darkport.co.uk` for consultation.
> All credit for the original idea and implementation goes to him; this fork continues the project under the same MIT license.

# CTGazer

*(formerly bucket-stream — see the fork notice above)*

**Watch certificate transparency logs: find public Amazon S3 buckets — or discover and store every domain/subdomain you see.**

This tool listens to certificate transparency logs (via certstream) and works in one of two modes:

- **Bucket hunt mode** (default) — generates permutations of each certificate's domain names and checks them against Amazon S3 to find public buckets.
- **Domain discovery mode** (`-d/--discover`) — stores every (filtered) domain/subdomain in a database, uniquely, with a first-seen timestamp and optional DNS resolution. No S3 checks.

![Demo](https://i.imgur.com/ZFkIYhD.jpg)

## What's different in this fork

- **Modernized codebase** — Python 3.10+, managed with [uv](https://docs.astral.sh/uv/) (`uv sync && uv run ctgazer`), current dependency versions. The original 2017-era pins no longer even install on modern Python.
- **New: domain discovery mode** (`-d/--discover`) — unique per-domain storage with first-seen timestamps, optional DNS resolution (`--resolve`), SQLite storage with a label-reversed index for fast subdomain-tree queries. See [Domain discovery mode](#domain-discovery-mode).
- **Customizable domain filters** — the hardcoded "cut the crap" rules are now a `filters:` section in `config.yaml` (substring/regex include & exclude lists, structural limits). See [Configuration](#configuration).
- **`--certstream-url`** — connect to any certstream-compatible server (e.g. self-hosted), including lightweight `/domains-only` streams.
- **Robustness fixes** — certstream 1.12 API compatibility, graceful config-file errors, defensive handling of lite streams that omit the certificate chain.

## A word from the original author

**Be responsible.** In the words of [eth0izzle](https://github.com/eth0izzle): *"I mainly created this tool to highlight the risks associated with public S3 buckets and to put a different spin on the usual dictionary based attacks."* Some quick tips if you use S3 buckets:

1) Randomise your bucket names! There is no need to use `company-backup.s3.amazonaws.com`.
2) Set appropriate permissions and audit regularly. If possible create two buckets - one for your public assets and another for private data.
3) Be mindful about **your data**. What are suppliers, contractors and third parties doing with it? Where and how is it stored? These basic questions should be addressed in every info sec policy.
4) Try [Amazon Macie](https://aws.amazon.com/macie/) - it can automatically classify and secure sensitive data.

*(Upstream also thanks David (@riskobscurity), the original author's good friend, for the idea.)*

## Installation

Python 3.10+ and [uv](https://docs.astral.sh/uv/) are required. Then just:

1. Clone **this fork** (the upstream original lives at [eth0izzle/bucket-stream](https://github.com/eth0izzle/bucket-stream))
2. `uv sync`
3. `uv run ctgazer`

You can also run it as a module (`uv run python -m ctgazer`) or via the legacy launcher (`uv run python bucket-stream.py` (the legacy launcher, kept under the original project's name)).

## Usage

Simply run `uv run ctgazer`.

If you provide AWS access and secret keys in `config.yaml` CTGazer will attempt to access authenticated buckets and identity the buckets owner. **Unauthenticated users are severely rate limited.**

    usage: ctgazer

    Watch certificate transparency logs: find public Amazon S3 buckets, or
    discover and store domains/subdomains (--discover).

    options:
      -h, --help            show this help message and exit
      --only-interesting    Only log 'interesting' buckets whose contents match
                            anything within keywords.txt (default: False)
      --skip-lets-encrypt   Skip certs (and thus listed domains) issued by Let's
                            Encrypt CA (default: False)
      -t, --threads         Number of threads to spawn. More threads = more power.
                            Limited to 5 threads if unauthenticated. (default: 20)
      --ignore-rate-limiting
                            If you ignore rate limits not all buckets will be
                            checked (default: False)
      -l, --log             Log found buckets to a file buckets.log (default:
                            False)
      -s, --source SOURCE   Data source to check for bucket permutations. Uses
                            certificate transparency logs if not specified.
                            (default: None)
      --certstream-url CERTSTREAM_URL
                            WebSocket URL of the certstream server to connect
                            to. (default: wss://certstream.calidog.io)
      -d, --discover        Domain discovery mode: store every filtered
                            certificate domain in the database (unique per
                            domain, with first-seen timestamp). No S3 checks.
                            (default: False)
      --db                  SQLite database file used by --discover. (default:
                            domains.db)
      --resolve             With --discover: resolve each newly discovered
                            domain and store its IPs. (default: False)
      --dns-workers         Concurrent DNS resolver threads used with
                            --resolve. (default: 50)
      --stdout              With --discover: echo each newly discovered domain
                            to stdout. (default: False)
      -p, --permutations PERMUTATIONS
                            Path of file containing a list of permutations to try
                            (see permutations/ dir). (default: permutations/default.txt)

## Configuration

`config.yaml` (repository root) controls runtime behavior:

| Key | Default | Description |
|-----|---------|-------------|
| `aws_access_key` / `aws_secret` | empty | AWS credentials. When set, buckets are checked via the S3 API with owner + ACL reporting; without them, plain HTTP checks are used and threads are capped at 5. |
| `queue_size` | 100 | Size of the bucket-check queue. |
| `update_interval` | 30 | Seconds between status updates. |
| `rate_limit_sleep` | 10 | Seconds to sleep when AWS rate-limits you. |
| `slack_webhook` | empty | Slack webhook URL to post found buckets to. |

### Domain filters

The rules deciding which certificate domains are turned into bucket candidates are
customizable via an optional `filters:` section (values shown are the defaults,
reproducing the original hardcoded behavior):

```yaml
filters:
  skip_wildcards: true      # ignore *.example.com names
  skip_idn: true            # ignore internationalized xn--... names
  max_hyphens: 3            # reject names containing more hyphens than this
  max_dots: 3               # reject names containing more dots than this
  exclude_substrings:       # reject names containing any of these substrings
    - cloudflaressl
  exclude_regex: []         # reject names matching any of these regexes
  include_regex: []         # if non-empty, ONLY names matching at least one regex are processed
```

Example — only watch certificates belonging to specific organizations:

```yaml
filters:
  include_regex:
    - '(^|\.)example\.com$'
    - '(^|\.)corp\.io$'
```

Notes:
- Filters apply to certificate-transparency mode only; `-s/--source` files are used as-is.
- Matching is case-insensitive; regexes use Python `re` syntax. Invalid patterns abort startup with a clear error.
- The active filter configuration is printed at startup.
- `keywords.txt` (used by `--only-interesting`) and the permutation files (`-p/--permutations`) remain file-based and customizable.

## Domain discovery mode

If you only care about the domains themselves (no S3 checking), use `-d/--discover`:

```bash
uv run ctgazer -d                        # store domains only
uv run ctgazer -d --resolve              # also resolve and store IPs
uv run ctgazer -d --resolve --stdout     # echo each new domain to the terminal
uv run ctgazer -d --db /path/to/domains.db
```

Every domain passing the [domain filters](#domain-filters) is stored **once** in a SQLite database
(`domains.db` by default), with the UTC timestamp of the **first** time it was seen:

- `domains` table — `name` (UNIQUE), `reversed_name` (label-reversed, for fast subtree queries),
  `first_seen`, `dns_checked_at`
- `resolutions` table — one row per (domain, IP) pair; populated by `--resolve` via the OS resolver
  with a bounded worker pool (`--dns-workers`)

Re-observations never write anything: uniqueness is enforced by the database
(`INSERT OR IGNORE`), and only genuinely new names are resolved.

Query examples:

```bash
# latest discoveries
sqlite3 domains.db "SELECT name, first_seen FROM domains ORDER BY first_seen DESC LIMIT 20;"

# every subdomain under example.com (uses the reversed index: com.example.*)
sqlite3 domains.db "SELECT name FROM domains WHERE reversed_name >= 'com.example.' AND reversed_name < 'com.example/';"

# domains and their resolved IPs
sqlite3 domains.db "SELECT d.name, r.ip FROM resolutions r JOIN domains d ON d.id = r.domain_id;"
```

Notes:

- `--resolve` uses the OS resolver and only resolves **new** domains; names that do not resolve
  are marked in `dns_checked_at` but get no IP rows. Wildcards are stored but never resolved.
- `-d -s file.txt` seeds the database from a file (one domain per line, normalized) and exits.
- Each domain is resolved exactly once — there is no periodic re-resolution.
- SQLite is deliberately simple and dependency-free. For full-firehose collection
  (10-20M new names/day) use a self-hosted certstream server (`/domains-only` streams are
  supported natively: just point `--certstream-url` at it) and a PostgreSQL-backed store.

## F.A.Qs

- **Nothing appears to be happening**

   Patience! Sometimes certificate transparency logs can be quiet for a few minutes. Ideally provide AWS secrets in `config.yaml` as this greatly speeds up the checking rate.

- **The certstream connection keeps dropping / are there other free public certstream servers?**

   `wss://certstream.calidog.io` (the default) is currently the **only** free public certstream server. It is often at capacity and may close or pause connections; the tool reconnects automatically.

   Other options:

   - ~~`wss://api.certstream.dev/`~~ — was briefly free, but now requires a paid API key (HTTP 401 without one) and [certstream.dev](https://certstream.dev) has announced the hosted API closes on **December 13, 2026**. Not usable.
   - **Self-host a certstream-compatible server** (free, speaks the exact same protocol - just point `--certstream-url` at it):

     ```bash
     # certstream-server-rust (Rust, single binary, also supports SSE)
     docker run -d -p 8080:8080 ghcr.io/reloading01/certstream-server-rust:latest

     # certstream-server-go (drop-in replacement for the official server)
     docker run -d -p 8080:8080 0rickyy0/certstream-server-go
     ```

     then run: `uv run ctgazer --certstream-url ws://localhost:8080`

   **Endpoint streams:** both servers expose `/` (lite, default - no `chain` field), `/full-stream` (adds DER + chain) and `/domains-only`. ctgazer only needs domains, so `/` is fine — **but if you run with `--skip-lets-encrypt`, point `--certstream-url` at `/full-stream`** (the Let's Encrypt filter reads the certificate chain, which lite streams omit).

   **Self-host requirements:** a 1 vCPU / 1 GB RAM box is plenty (measured: ~0.2 core + 80 MB RAM for server-rust, ~40 MB idle for server-go). No database, no AWS keys. **Certificates are never stored** — both are stream-through; server-rust keeps only a tiny state file of log positions (`-v certstream-state:/data`) so it resumes after restarts, server-go persists nothing. The real cost is **bandwidth**: expect ~10-15 Mbit/s of continuous inbound traffic from the CT logs (~130-160 GB/day), plus one open port for your ctgazer client.

- **I found something highly confidential**

   **Report it** - please! You can usually figure out the owner from the bucket name or by doing some quick reconnaissance. Failing that contact Amazon's support teams.

## Contributing

The contributing workflow below is inherited from upstream (the original repo, fittingly, was a fork-me project):

1. Fork it, baby!
2. Create your feature branch: `git checkout -b my-new-feature`
3. Commit your changes: `git commit -am 'Add some feature'`
4. Push to the branch: `git push origin my-new-feature`
5. Submit a pull request.

For issues with the **original** tool's core ideas, consider the upstream project; for issues with this fork's modernization or the discovery mode, open them here.

## Credits

- **[eth0izzle](https://github.com/eth0izzle) (Paul)** — original author of bucket-stream (2017). This entire project exists because of his work.
- **David (@riskobscurity)** — original idea (per upstream).
- **[CaliDog](https://github.com/CaliDog)** — certstream and the public certstream feed.
- **[d-Rickyy-b](https://github.com/d-Rickyy-b)** and **[reloading01](https://github.com/reloading01)** — open-source certstream server implementations referenced for self-hosting.

## License

MIT. Copyright (c) 2017 (upstream, see [LICENSE](LICENSE)); this fork's changes are published under the same license.
