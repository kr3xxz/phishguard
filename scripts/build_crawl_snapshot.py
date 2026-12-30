"""One-time builder of the Common Crawl snapshot that is bundled in ``bundled/``.

This is the only place where the crawl index is queried. It reads blocks of the static index files
of one pinned crawl with HTTP range requests (never the rate-limited CDX API, never a crawled page)
and writes three small files that the normal build uses instead of the network:

* ``commoncrawl_<crawl>_random_pages.csv.gz``  home pages and a few other pages per registered
  domain from blocks chosen at random (the pool of legitimate URLs for the fresh hold-out set);
* ``commoncrawl_<crawl>_signin_pages.csv.gz``  sign-in-style pages on Tranco-ranked registered
  domains, a few per domain (training pool and provenance of the legitimate sign-in set);
* ``commoncrawl_<crawl>_blocks.csv``           every block that was read, for the record.

Blocks are cached under ``data/raw/commoncrawl/<crawl>/blocks``, so an interrupted run resumes.

Usage (from the project folder):
    .venv\\Scripts\\python.exe -I scripts\\build_crawl_snapshot.py --plan     # show what would be read
    .venv\\Scripts\\python.exe -I scripts\\build_crawl_snapshot.py            # read the blocks, write files
"""

from __future__ import annotations

import argparse
import csv
import gzip
import http.client
import io
import sys
import time
import urllib.error
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from phishguard import config, crawlindex, data, features
from phishguard.integrity import sha256_file

RANDOM_BLOCKS = 600
GUIDED_PER_DOMAIN = 1
WELLKNOWN_MAX_BLOCKS = 6
DEEP_PER_DOMAIN = 3
PLAIN_PER_DOMAIN = 8
QUERY_PER_DOMAIN = 4
REDIRECT_PER_DOMAIN = 4
WORKERS = 3
RETRIES = 6

#: Where sign-in pages of a well-known service usually live, most common first.
PATH_PROBES = ("/login", "/signin", "/account", "/auth", "/sign-in", "/users/sign_in")
HOST_PROBES = ("login", "accounts", "account", "auth", "signin", "id", "sso", "secure", "my", "myaccount")


def load_wellknown(path: Path) -> list[tuple[str, str]]:
    with open(path, encoding="utf-8", newline="") as handle:
        return [(row["domain"].strip().lower(), row["category"].strip()) for row in csv.DictReader(handle)]


def wellknown_blocks(table: crawlindex.BlockTable, hosts: list[str]) -> list[int]:
    """Blocks that can hold the usual sign-in addresses of each listed service (a few per service)."""
    picked: list[int] = []
    for host in hosts:
        key = crawlindex.host_key(host)
        prefixes = [f"{key}){path}" for path in PATH_PROBES] + [f"{key},{label})" for label in HOST_PROBES]
        own: list[int] = []
        for prefix in prefixes:
            for index in list(table.blocks_for_prefix(prefix))[:2]:
                if index not in own:
                    own.append(index)
        picked.extend(own[:WELLKNOWN_MAX_BLOCKS])
    return sorted(set(picked))


def fetch_with_retries(url: str, start: int, length: int) -> bytes:
    """`data.fetch_range` with exponential back-off, for throttling (HTTP 503) and network hiccups."""
    delay = 2.0
    for attempt in range(RETRIES):
        try:
            return data.fetch_range(url, start, length)
        except (urllib.error.URLError, http.client.HTTPException, TimeoutError, ConnectionError) as error:
            if attempt == RETRIES - 1:
                raise
            print(f"  retry {attempt + 1} for {url.rsplit('/', 1)[1]}@{start}: {error}", flush=True)
            time.sleep(delay)
            delay *= 2
    raise AssertionError("unreachable")


def read_blocks(table: crawlindex.BlockTable, indices: list[int]) -> Iterator[tuple[int, str]]:
    """Yield (block number, text) in order, downloading up to WORKERS blocks at a time."""

    def one(index: int) -> tuple[int, str]:
        file, offset, length = table.location(index)
        text = data.read_block(file, offset, length, fetch=fetch_with_retries)
        return index, text

    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        for start in range(0, len(indices), 30):  # small batches: at most 30 block texts in memory
            yield from pool.map(one, indices[start : start + 30])


def write_gzip_csv(path: Path, header: list[str], rows: list[list]) -> None:
    """Deterministic gzip CSV: same rows -> same bytes (no timestamp or file name in the header)."""
    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(header)
    writer.writerows(rows)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "wb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as packed:
        packed.write(buffer.getvalue().encode("utf-8"))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--plan", action="store_true", help="only print how many blocks would be read")
    arguments = parser.parse_args()
    sys.stdout.reconfigure(errors="backslashreplace")

    table_path = config.CRAWL_DIR / config.CRAWL_BLOCK_TABLE
    if not table_path.is_file():
        print(f"missing {table_path}: download {config.CRAWL_INDEX_URL}{config.CRAWL_BLOCK_TABLE} first")
        return 1
    if sha256_file(table_path) != config.CRAWL_BLOCK_TABLE_SHA256:
        print("the block table does not match its pinned SHA-256")
        return 1
    table = crawlindex.load_block_table(table_path)
    tranco = next(source for source in data.SOURCES if source.kind == "tranco")
    ranks = data.load_tranco(config.RAW_DIR / tranco.filename)
    wellknown = load_wellknown(config.BUNDLED_DIR / "wellknown_services.csv")

    random_blocks = crawlindex.pick_random_blocks(len(table), RANDOM_BLOCKS, seed=config.SEED)
    guided = crawlindex.guided_blocks(table, ranks, per_domain=GUIDED_PER_DOMAIN, seed=config.SEED)
    probes = wellknown_blocks(table, [host for host, _ in wellknown])
    kinds: dict[int, str] = {}
    for kind, indices in (("wellknown", probes), ("guided", guided), ("random", random_blocks)):
        for index in indices:
            kinds[index] = kind  # a block that is both random and something else counts as random
    todo = sorted(kinds)
    total_bytes = sum(table.location(index)[2] for index in todo)
    print(f"block table: {len(table):,} blocks; ranked domains: {len(ranks):,}; well-known services: {len(wellknown)}")
    print(f"blocks to read: random {len(random_blocks)}, guided {len(guided)}, well-known {len(probes)}, "
          f"distinct {len(todo)} = {total_bytes / 1e6:.0f} MB")
    if arguments.plan:
        return 0

    started = time.time()
    random_set = set(random_blocks)
    random_rows: list[list] = []

    def all_lines() -> Iterator[crawlindex.IndexLine]:
        for done, (index, text) in enumerate(read_blocks(table, todo), start=1):
            lines = list(crawlindex.parse_index_lines(text))
            if index in random_set:
                for page in crawlindex.sample_block_pages(lines, deep_per_domain=DEEP_PER_DOMAIN):
                    random_rows.append([page.url, page.kind, page.timestamp, page.domain_pages, index])
            if done % 100 == 0:
                print(f"  {done}/{len(todo)} blocks, {time.time() - started:.0f} s", flush=True)
            yield from lines

    signin = crawlindex.collect_signin_pages(
        all_lines(), ranks, plain_per_domain=PLAIN_PER_DOMAIN, query_per_domain=QUERY_PER_DOMAIN,
        redirect_per_domain=REDIRECT_PER_DOMAIN,
    )
    stem = f"commoncrawl_{config.CRAWL_ID}"
    outputs = {
        f"{stem}_random_pages.csv.gz": (
            ["url", "kind", "timestamp", "domain_pages", "block"],
            sorted(random_rows),
        ),
        f"{stem}_signin_pages.csv.gz": (
            ["url", "style", "status", "timestamp", "rank", "domain"],
            [[row.url, row.style, row.status, row.timestamp, row.rank, features.registered_domain(row.url)]
             for row in signin],
        ),
    }
    for name, (header, rows) in outputs.items():
        write_gzip_csv(config.BUNDLED_DIR / name, header, rows)
        print(f"{name}: {len(rows):,} rows, SHA-256 {sha256_file(config.BUNDLED_DIR / name)}")
    manifest = config.BUNDLED_DIR / f"{stem}_blocks.csv"
    with open(manifest, "w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(["block", "kind", "file", "offset", "length"])
        writer.writerows([index, kinds[index], *table.location(index)] for index in todo)
    print(f"{manifest.name}: {len(todo):,} rows, SHA-256 {sha256_file(manifest)}")
    print(f"done in {time.time() - started:.0f} s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
