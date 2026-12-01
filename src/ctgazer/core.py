#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""Find interesting Amazon S3 buckets by watching certificate transparency logs.

Modernized port of the original bucket-stream.py script (Python 2/3, 2017-era
dependencies) to a packaged, Python 3.10+ application.
"""

import argparse
import json
import logging
import os
import queue
import re
import signal
import socket
import sqlite3
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Event, Lock, Thread

import requests
import tldextract
import yaml
from boto3.session import Session
from certstream.core import CertStreamClient
from requests.adapters import HTTPAdapter
from termcolor import cprint

# Use the public suffix list snapshot bundled with tldextract instead of
# fetching a fresh copy over the network on every run.
_extract = tldextract.TLDExtract(suffix_list_urls=())

ARGS = argparse.Namespace()
CONFIG: dict = {}
KEYWORDS: list = []
S3_URL = "http://s3-1-w.amazonaws.com"
BUCKET_HOST = "%s.s3.amazonaws.com"
CERTSTREAM_URL = "wss://certstream.calidog.io"
QUEUE_SIZE = 0
UPDATE_INTERVAL = 0  # seconds
RATE_LIMIT_SLEEP = 0  # seconds
THREADS = list()
THREAD_EVENT = Event()
FOUND_COUNT = 0


def _load_yaml(path: str) -> dict:
    try:
        with open(path, encoding="utf-8") as f:
            return yaml.safe_load(f) or {}
    except FileNotFoundError:
        sys.exit(f"Could not find '{path}' - run ctgazer from the repository root.")
    except yaml.YAMLError as e:
        sys.exit(f"Could not parse '{path}': {e}")


def _load_lines(path: str) -> list:
    try:
        with open(path, encoding="utf-8") as f:
            return [line.strip() for line in f]
    except FileNotFoundError:
        sys.exit(f"Could not find '{path}' - run ctgazer from the repository root.")


class UpdateThread(Thread):
    def __init__(self, q, *args, **kwargs):
        self.q = q
        self.checked_buckets_since_last_update = 0

        super().__init__(*args, **kwargs)

    def run(self):
        global THREAD_EVENT

        while not THREAD_EVENT.is_set():
            checked_buckets = len(self.q.checked_buckets)

            if checked_buckets > 1:
                cprint("{0} buckets checked ({1:.0f}b/s), {2} buckets found".format(
                    checked_buckets,
                    (checked_buckets - self.checked_buckets_since_last_update) / UPDATE_INTERVAL,
                    FOUND_COUNT), "cyan")

            self.checked_buckets_since_last_update = checked_buckets
            THREAD_EVENT.wait(UPDATE_INTERVAL)


class _DomainFilter:
    """Configurable filter deciding which certificate domains are processed.

    Built from the optional `filters:` section of config.yaml. The defaults
    reproduce the original hardcoded "cut the crap" behaviour exactly.
    """

    def __init__(self, cfg=None):
        cfg = cfg or {}
        self.skip_wildcards = bool(cfg.get("skip_wildcards", True))
        self.skip_idn = bool(cfg.get("skip_idn", True))
        try:
            self.max_hyphens = int(cfg.get("max_hyphens", 3))
            self.max_dots = int(cfg.get("max_dots", 3))
        except (TypeError, ValueError):
            sys.exit("filters.max_hyphens / filters.max_dots must be integers")

        self.exclude_substrings = [str(s).lower() for s in cfg.get("exclude_substrings", ["cloudflaressl"])]
        try:
            self.include_regex = [re.compile(p, re.IGNORECASE) for p in (cfg.get("include_regex") or [])]
            self.exclude_regex = [re.compile(p, re.IGNORECASE) for p in (cfg.get("exclude_regex") or [])]
        except re.error as e:
            sys.exit("Invalid regex in filters config: {}".format(e))

    @classmethod
    def from_config(cls, config):
        return cls(config.get("filters") or {})

    def skip(self, domain):
        """Return True if the domain should NOT be processed."""
        d = domain.lower()
        if self.skip_wildcards and d.startswith("*."):
            return True
        if self.skip_idn and "xn--" in d:
            return True
        if d.count("-") > self.max_hyphens:
            return True
        if d.count(".") > self.max_dots:
            return True
        if any(s in d for s in self.exclude_substrings):
            return True
        if any(rx.search(d) for rx in self.exclude_regex):
            return True
        if self.include_regex and not any(rx.search(d) for rx in self.include_regex):
            return True
        return False

    def describe(self):
        return ("wildcards={} idn={} max_hyphens={} max_dots={} "
                "exclude_substrings={} include_regex={} exclude_regex={}".format(
                    self.skip_wildcards, self.skip_idn, self.max_hyphens, self.max_dots,
                    len(self.exclude_substrings), len(self.include_regex), len(self.exclude_regex)))


class CertStreamThread(Thread):
    def __init__(self, q, domain_filter, domain_queue=None, *args, **kwargs):
        self.q = q
        self.filter = domain_filter
        self.domain_queue = domain_queue  # when set, discovered domains go here (discovery mode)
        self.c = CertStreamClient(
            self.process, url=ARGS.certstream_url, skip_heartbeats=True, on_open=None, on_error=None)

        super().__init__(*args, **kwargs)

    def run(self):
        global THREAD_EVENT
        while not THREAD_EVENT.is_set():
            cprint("Waiting for Certstream events - this could take a few minutes to queue up...",
                   "yellow", attrs=["bold"])
            self.c.run_forever()
            THREAD_EVENT.wait(10)

    def process(self, message, context):
        mtype = message.get("message_type")

        if mtype == "certificate_update":
            all_domains = message["data"]["leaf_cert"]["all_domains"]

            # NOTE: lite certstream streams (the default `/` endpoint) omit the
            # `chain` field - the Let's Encrypt filter silently does nothing there.
            # Use a /full-stream URL with --certstream-url for that feature.
            chain = message["data"].get("chain")
            if ARGS.skip_lets_encrypt and chain and "Let's Encrypt" in chain[0]["subject"]["aggregated"]:
                return
        elif mtype == "dns_entries":
            # /domains-only streams (self-hosted certstream servers) send a flat
            # list of domain names instead of certificate objects.
            all_domains = message["data"]
        else:  # heartbeat, stats, ...
            return

        for domain in set(all_domains):
            if self.filter.skip(domain):
                continue

            if self.domain_queue is not None:  # discovery mode: store the domain itself
                name = _normalize_domain(domain)
                if name:
                    self.domain_queue.put(name)
                continue

            parts = _extract(domain)
            for permutation in get_permutations(parts.domain, parts.subdomain):
                self.q.put(BUCKET_HOST % permutation)


class BucketQueue(queue.Queue):
    def __init__(self, maxsize):
        self.lock = Lock()
        self.checked_buckets = list()
        self.rate_limited = False
        self.next_yield = 0

        super().__init__(maxsize)

    def put(self, bucket_url):
        if bucket_url not in self.checked_buckets:
            self.checked_buckets.append(bucket_url)
            super().put(bucket_url)

    def get(self):
        global THREAD_EVENT
        with self.lock:
            t = time.monotonic()
            if self.rate_limited and t < self.next_yield:
                cprint("You have hit the AWS rate limit - slowing down... (tip: enter credentials in config.yaml)", "yellow")
                THREAD_EVENT.wait(self.next_yield - t)
                t = time.monotonic()
                self.rate_limited = False

            self.next_yield = t + RATE_LIMIT_SLEEP

        return super().get()


class BucketWorker(Thread):
    def __init__(self, q, *args, **kwargs):
        self.q = q
        self.use_aws = bool(CONFIG["aws_access_key"]) and bool(CONFIG["aws_secret"])

        if self.use_aws:
            self.session = Session(
                aws_access_key_id=CONFIG["aws_access_key"], aws_secret_access_key=CONFIG["aws_secret"]).resource("s3")
        else:
            self.session = requests.Session()
            self.session.mount(
                "http://", HTTPAdapter(pool_connections=ARGS.threads, pool_maxsize=QUEUE_SIZE, max_retries=0))

        super().__init__(*args, **kwargs)

    def run(self):
        global THREAD_EVENT
        while not THREAD_EVENT.is_set():
            try:
                bucket_url = self.q.get()
                self.__check_boto(
                    bucket_url) if self.use_aws else self.__check_http(bucket_url)
            except Exception as e:
                print(e)
            finally:
                self.q.task_done()

    def __check_http(self, bucket_url):
        check_response = self.session.head(
            S3_URL, timeout=3, headers={"Host": bucket_url})

        if not ARGS.ignore_rate_limiting\
                and (check_response.status_code == 503 and check_response.reason == "Slow Down"):
            self.q.rate_limited = True
            # add it back to the queue for re-processing
            self.q.put(bucket_url)
        elif check_response.status_code == 307:  # valid bucket, lets check if its public
            new_bucket_url = check_response.headers["Location"]
            bucket_response = requests.request(
                "GET" if ARGS.only_interesting else "HEAD", new_bucket_url, timeout=3)

            if bucket_response.status_code == 200\
                    and (not ARGS.only_interesting or
                             (ARGS.only_interesting and any(keyword in bucket_response.text for keyword in KEYWORDS))):
                self.__output("Found bucket '{}'".format(new_bucket_url), "green")
                self.__log(new_bucket_url)

    def __check_boto(self, bucket_url):
        bucket_name = bucket_url.replace(".s3.amazonaws.com", "")

        try:
            # just to check if the bucket exists. Throws NoSuchBucket exception if not
            self.session.meta.client.head_bucket(Bucket=bucket_name)

            if not ARGS.only_interesting or\
                    (ARGS.only_interesting and self.__bucket_contains_any_keywords(bucket_name)):
                owner = None
                acls = None

                try:
                    # todo: also check IAM policy as it can override ACLs
                    acl = self.session.meta.client.get_bucket_acl(Bucket=bucket_name)
                    owner = acl["Owner"]["DisplayName"]
                    acls = ". ACLs = {} | {}".format(self.__get_group_acls(acl, "AllUsers"),
                                                     self.__get_group_acls(acl, "AuthenticatedUsers"))
                except Exception:
                    acls = ". ACLS = (could not read)"

                color = "green" if not owner else "magenta"
                self.__output("Found bucket '{}'. Owned by '{}'{}".format(
                    bucket_url, owner if owner else "(unknown)", acls), color)
                self.__log(bucket_url)
        except Exception:
            pass

    def __get_group_acls(self, acl, group):
        group_uri = "http://acs.amazonaws.com/groups/global/%s" % group
        perms = [g["Permission"] for g in acl["Grants"]
                 if g["Grantee"]["Type"] == "Group" and g["Grantee"]["URI"] == group_uri]

        return "{}: {}".format(group, ", ".join(perms) if perms else "(none)")

    def __bucket_contains_any_keywords(self, bucket_name):
        try:
            objects = [o.key for o in self.session.Bucket(bucket_name).objects.all()]
            return any(keyword in ",".join(objects) for keyword in KEYWORDS)
        except Exception:
            return False

    def __log(self, new_bucket_url):
        global FOUND_COUNT
        FOUND_COUNT += 1

        if ARGS.log_to_file:
            with open("buckets.log", "a+") as log:
                log.write("%s%s" % (new_bucket_url, os.linesep))

    def __output(self, line, color=None):
        cprint(line, color, attrs=["bold"])

        if CONFIG["slack_webhook"]:
            resp = requests.post(CONFIG['slack_webhook'], data=json.dumps({'text': line}), headers={'Content-Type': 'application/json'})
            if resp.status_code != 200:
                cprint("Could not send to your Slack Webhook. Server returned: %s" % resp.status_code, "red")


def get_permutations(domain, subdomain=None):
    perms = [
        "%s" % domain,
        "www-%s" % domain,
        "%s-www" % domain,
    ]

    perms.extend([line.strip() % domain for line in open(ARGS.permutations, encoding="utf-8")])

    if subdomain is not None:
        perms.extend([
            "%s-%s" % (subdomain, domain) if subdomain else "",
            "%s-%s" % (domain, subdomain) if subdomain else ""
        ])

    return filter(None, perms)


def _normalize_domain(name):
    """Lowercase and strip the trailing dot so identical names dedupe to one row."""
    d = name.strip().lower().rstrip(".")
    return d or None


def _reverse_domain(name):
    """Reverse label order: www.example.com -> com.example.www (for subtree range scans)."""
    return ".".join(reversed(name.split(".")))


def _resolve_host(host):
    """Resolve a hostname via the OS resolver; return sorted list of unique IPs."""
    try:
        infos = socket.getaddrinfo(host, None)
        return sorted({info[4][0] for info in infos})
    except (socket.gaierror, OSError):
        return []


class DomainStore:
    """SQLite-backed unique domain inventory (one row per domain, first-seen timestamp).

    Deduplication is enforced by the UNIQUE constraint; insert_domains() returns only
    the genuinely new names (INSERT OR IGNORE ... RETURNING), so re-observations write
    nothing and re-resolve nothing.
    """

    def __init__(self, path):
        self.conn = sqlite3.connect(path, check_same_thread=False)
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=NORMAL")
        self.conn.executescript("""
            CREATE TABLE IF NOT EXISTS domains (
                id             INTEGER PRIMARY KEY,
                name           TEXT NOT NULL UNIQUE,
                reversed_name  TEXT NOT NULL,
                first_seen     TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
                dns_checked_at TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_domains_reversed ON domains (reversed_name);
            CREATE TABLE IF NOT EXISTS resolutions (
                domain_id  INTEGER NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
                ip         TEXT NOT NULL,
                first_seen TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
                PRIMARY KEY (domain_id, ip)
            );
        """)
        self.conn.commit()

    def insert_domains(self, rows):
        """rows: iterable of (name, reversed_name). Returns [(id, name)] of NEW rows only."""
        cur = self.conn.cursor()
        inserted = []
        try:
            for name, reversed_name in rows:
                r = cur.execute(
                    "INSERT OR IGNORE INTO domains (name, reversed_name) VALUES (?, ?) RETURNING id, name",
                    (name, reversed_name)).fetchone()
                if r:
                    inserted.append((r[0], r[1]))
            self.conn.commit()
        except Exception:
            self.conn.rollback()
            raise
        return inserted

    def record_dns(self, checked_ids, resolved_items):
        """Mark domains as DNS-checked and store their IPs (one row per domain+ip)."""
        if not checked_ids and not resolved_items:
            return
        cur = self.conn.cursor()
        try:
            now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            cur.executemany("UPDATE domains SET dns_checked_at = ? WHERE id = ?",
                            [(now, did) for did in checked_ids])
            cur.executemany("INSERT OR IGNORE INTO resolutions (domain_id, ip) VALUES (?, ?)",
                            [(did, ip) for did, ips in resolved_items for ip in ips])
            self.conn.commit()
        except Exception:
            self.conn.rollback()
            raise


class DomainStoreWorker(Thread):
    """Consumes discovered domain names, batch-inserts them, optionally resolves new ones."""

    def __init__(self, store, domain_queue, resolve=False, dns_workers=50, echo=False,
                 batch_size=500, flush_interval=1.0, *args, **kwargs):
        self.store = store
        self.q = domain_queue
        self.resolve = resolve
        self.echo = echo
        self.batch_size = batch_size
        self.flush_interval = flush_interval
        self._executor = ThreadPoolExecutor(max_workers=max(1, dns_workers)) if resolve else None
        self._pending = {}  # future -> (domain_id, name)
        self._buffer = []
        self._flushing = False  # True while a batch insert is in flight
        self._lock = Lock()
        self.stored = 0          # total unique domains stored
        self.new_since_last = 0  # new domains since last status line
        self.resolved_total = 0  # domains that produced at least one IP
        super().__init__(*args, **kwargs)

    @property
    def pending(self):
        with self._lock:
            return len(self._pending)

    def idle(self):
        return not self._flushing and self.q.empty() and not self._buffer and not self._pending

    def run(self):
        global THREAD_EVENT
        last_flush = time.monotonic()

        while not THREAD_EVENT.is_set():
            try:
                self._buffer.append(self.q.get(timeout=0.2))
            except queue.Empty:
                pass

            due = len(self._buffer) >= self.batch_size or (
                self._buffer and time.monotonic() - last_flush >= self.flush_interval)
            if due:
                self._flush()
                last_flush = time.monotonic()
            if self._executor:
                self._collect_dns()

        # shutdown: drain the queue, flush, wait for in-flight lookups
        while True:
            try:
                self._buffer.append(self.q.get_nowait())
            except queue.Empty:
                break
        self._flush()
        if self._executor:
            self._executor.shutdown(wait=True)
            self._collect_dns()

    def _flush(self):
        if not self._buffer:
            return
        batch = list(dict.fromkeys(n for n in self._buffer if n))  # dedupe within batch
        self._buffer = []
        self._flushing = True
        try:
            rows = [(n, _reverse_domain(n)) for n in batch]
            new = self.store.insert_domains(rows)

            with self._lock:
                self.stored += len(new)
                self.new_since_last += len(new)

            if self.echo:
                for _, name in new:
                    print(name)

            if self._executor:
                for did, name in new:
                    if name.startswith("*."):
                        # wildcards are not resolvable - mark checked, no lookups
                        self.store.record_dns([did], [])
                        continue
                    self._pending[self._executor.submit(_resolve_host, name)] = (did, name)
        finally:
            self._flushing = False

    def _collect_dns(self):
        done = [f for f in self._pending if f.done()]
        if not done:
            return
        checked_ids, resolved_items, resolved_new = [], [], 0
        for f in done:
            did, _ = self._pending.pop(f)
            checked_ids.append(did)
            try:
                ips = f.result()
            except Exception:
                ips = []
            if ips:
                resolved_items.append((did, ips))
                resolved_new += 1
        self.store.record_dns(checked_ids, resolved_items)
        with self._lock:
            self.resolved_total += resolved_new


class DiscoverUpdateThread(Thread):
    def __init__(self, worker, *args, **kwargs):
        self.worker = worker
        super().__init__(*args, **kwargs)

    def run(self):
        global THREAD_EVENT
        while not THREAD_EVENT.is_set():
            with self.worker._lock:
                stored = self.worker.stored
                new = self.worker.new_since_last
                resolved = self.worker.resolved_total
                self.worker.new_since_last = 0
            cprint("{0} unique domains stored ({1} new, {2} with IPs, {3} resolving)".format(
                stored, new, resolved, self.worker.pending), "cyan")
            THREAD_EVENT.wait(UPDATE_INTERVAL)


def stop():
    global THREAD_EVENT
    cprint("Kill command received - Quitting...", "yellow", attrs=["bold"])
    THREAD_EVENT.set()
    sys.exit(0)


def _signal_handler(signal, frame):
    stop()


def _start_bucket_scan(domain_filter):
    global THREADS

    if not CONFIG["aws_access_key"] or not CONFIG["aws_secret"]:
        cprint("It is highly recommended to enter AWS keys in config.yaml otherwise you will be severely rate limited!"
               "You might want to run with --ignore-rate-limiting", "red")

        if ARGS.threads > 5:
            cprint("No AWS keys, reducing threads to 5 to help with rate limiting.", "red")
            ARGS.threads = 5

    THREADS = list()

    cprint("Starting ctgazer with {0} threads. Loaded {1} permutations."
           .format(ARGS.threads, len(list(get_permutations("")))), "green")

    q = BucketQueue(maxsize=QUEUE_SIZE)
    THREADS.extend([BucketWorker(q) for _ in range(0, ARGS.threads)])
    THREADS.extend([UpdateThread(q)])

    if ARGS.source is None:
        cprint("Domain filter: {}".format(domain_filter.describe()), "cyan")
        THREADS.extend([CertStreamThread(q, domain_filter)])
    else:
        for line in Path(ARGS.source).read_text(encoding="utf-8").splitlines():
            for permutation in get_permutations(line.strip()):
                q.put(BUCKET_HOST % permutation)


def _start_discovery(domain_filter):
    global THREADS

    THREADS = list()
    store = DomainStore(ARGS.db)
    domain_queue = queue.Queue(maxsize=QUEUE_SIZE)

    worker = DomainStoreWorker(store, domain_queue, resolve=ARGS.resolve,
                               dns_workers=ARGS.dns_workers, echo=ARGS.stdout_new)
    THREADS.extend([worker, DiscoverUpdateThread(worker)])

    cprint("Domain discovery mode: db='{0}', DNS resolution {1}.".format(
        ARGS.db, "enabled (--resolve)" if ARGS.resolve else "disabled (use --resolve)"), "green")
    cprint("Domain filter: {}".format(domain_filter.describe()), "cyan")

    if ARGS.source is None:
        THREADS.append(CertStreamThread(None, domain_filter, domain_queue=domain_queue))
    else:
        # seed the store from a file (one domain per line; normalized, not filtered)
        for line in Path(ARGS.source).read_text(encoding="utf-8").splitlines():
            name = _normalize_domain(line)
            if name:
                domain_queue.put(name)


def main():
    global CONFIG, KEYWORDS, QUEUE_SIZE, UPDATE_INTERVAL, RATE_LIMIT_SLEEP, THREADS

    signal.signal(signal.SIGINT, _signal_handler)

    parser = argparse.ArgumentParser(
        prog="ctgazer",
        description="Watch certificate transparency logs: find public Amazon S3 buckets, "
                    "or discover and store domains/subdomains (--discover).",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter)
    parser.add_argument("--only-interesting", action="store_true", dest="only_interesting", default=False,
                        help="Only log 'interesting' buckets whose contents match anything within keywords.txt")
    parser.add_argument("--skip-lets-encrypt", action="store_true", dest="skip_lets_encrypt", default=False,
                        help="Skip certs (and thus listed domains) issued by Let's Encrypt CA")
    parser.add_argument("-t", "--threads", metavar="", type=int, dest="threads", default=20,
                        help="Number of threads to spawn. More threads = more power. Limited to 5 threads if unauthenticated.")
    parser.add_argument("--ignore-rate-limiting", action="store_true", dest="ignore_rate_limiting", default=False,
                        help="If you ignore rate limits not all buckets will be checked")
    parser.add_argument("-l", "--log", dest="log_to_file", default=False, action="store_true",
                        help="Log found buckets to a file buckets.log")
    parser.add_argument("-s", "--source", dest="source", default=None,
                        help="Data source to check for bucket permutations. Uses certificate transparency logs if not specified.")
    parser.add_argument("--certstream-url", dest="certstream_url", default=CERTSTREAM_URL,
                        help="WebSocket URL of the certstream server to connect to.")
    parser.add_argument("-d", "--discover", action="store_true", dest="discover", default=False,
                        help="Domain discovery mode: store every filtered certificate domain in the "
                             "database (unique per domain, with first-seen timestamp). No S3 checks.")
    parser.add_argument("--db", dest="db", default="domains.db", metavar="",
                        help="SQLite database file used by --discover.")
    parser.add_argument("--resolve", action="store_true", dest="resolve", default=False,
                        help="With --discover: resolve each newly discovered domain and store its IPs.")
    parser.add_argument("--dns-workers", dest="dns_workers", type=int, default=50, metavar="",
                        help="Concurrent DNS resolver threads used with --resolve.")
    parser.add_argument("--stdout", action="store_true", dest="stdout_new", default=False,
                        help="With --discover: echo each newly discovered domain to stdout.")
    parser.add_argument("-p", "--permutations", dest="permutations", default="permutations/default.txt",
                        help="Path of file containing a list of permutations to try (see permutations/ dir).")

    parser.parse_args(namespace=ARGS)
    logging.disable(logging.WARNING)

    CONFIG = _load_yaml("config.yaml")
    KEYWORDS = _load_lines("keywords.txt")
    QUEUE_SIZE = CONFIG['queue_size']
    UPDATE_INTERVAL = CONFIG['update_interval']  # seconds
    RATE_LIMIT_SLEEP = CONFIG['rate_limit_sleep']  # seconds

    domain_filter = _DomainFilter.from_config(CONFIG)

    if ARGS.discover:
        _start_discovery(domain_filter)
    else:
        _start_bucket_scan(domain_filter)

    for t in THREADS:
        t.daemon = True
        t.start()

    if ARGS.discover and ARGS.source is not None:
        # discovery from a source file: exit once everything is stored (and resolved)
        while not THREADS[0].idle():
            time.sleep(0.2)
        stop()

    while True:
        try:
            signal.pause()
        except AttributeError:
            # signal.pause() not implemented on windows
            while not THREAD_EVENT.is_set():
                time.sleep(1)

        stop()


if __name__ == "__main__":
    main()
