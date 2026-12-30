"""One-time builder of the Common Crawl material that v1.2 adds to ``bundled/``.

Like ``scripts/build_crawl_snapshot.py`` (which made the v1.1 bundle and is kept unchanged as the
record of how that was done), this reads blocks of the static index files of a pinned crawl with
HTTP range requests: never the rate-limited CDX API, never a crawled page. Two crawls are read, and
each for one purpose only:

* October 2026 (``CC-MAIN-2026-43``), evaluation data
    ``commoncrawl_CC-MAIN-2026-43_random_pages.csv.gz``  random blocks: the legitimate pool of the
                                                         fresh hold-out of v1.2
    ``commoncrawl_CC-MAIN-2026-43_idn_pages.csv.gz``     blocks of internationalised names: the pool
                                                         of ``tests/fixtures/legit_idn.csv``
* November 2026 (``CC-MAIN-2026-47``, the crawl of v1.1), training data
    ``commoncrawl_CC-MAIN-2026-47_random_pages_v12.csv.gz``  random blocks that v1.1 did not read
                                                             (nor their neighbours): long-tail pool
    ``commoncrawl_CC-MAIN-2026-47_idn_pages.csv.gz``         blocks of internationalised names

``commoncrawl_v12_blocks.csv`` lists every block that was read. Blocks are cached under
``data/raw/commoncrawl/<crawl>/blocks``, so an interrupted run resumes and a second run needs no
network.

Usage (from the project folder):
    .venv\\Scripts\\python.exe -I scripts\\build_crawl_snapshot_v12.py --plan    # show what would be read
    .venv\\Scripts\\python.exe -I scripts\\build_crawl_snapshot_v12.py           # read the blocks, write files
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

OCTOBER, NOVEMBER = config.HOLDOUT_V12_CRAWL_ID, config.CRAWL_ID
OCTOBER_RANDOM_BLOCKS = 700
NOVEMBER_RANDOM_BLOCKS = 1400
IDN_BLOCKS_PER_SUFFIX = 3
DEEP_PER_DOMAIN = 3
WORKERS = 2
RETRIES = 8
MAX_DELAY_S = 60.0
PASSES = 6  # a block that fails all its retries is tried again in a later pass
HEADER = ["url", "kind", "timestamp", "domain_pages", "block"]
NETWORK_ERRORS = (urllib.error.URLError, http.client.HTTPException, TimeoutError, ConnectionError)


def fetch_with_retries(url: str, start: int, length: int) -> bytes:
    """`data.fetch_range` with exponential back-off, for throttling (HTTP 503) and network hiccups."""
    delay = 2.0
    for attempt in range(RETRIES):
        try:
            return data.fetch_range(url, start, length)
        except NETWORK_ERRORS:
            if attempt == RETRIES - 1:
                raise
            time.sleep(delay)
            delay = min(delay * 2, MAX_DELAY_S)
    raise AssertionError("unreachable")


def fill_cache(crawl: str, table: crawlindex.BlockTable, indices: list[int]) -> None:
    """Download every block that the cache lacks. The server throttles in bursts (HTTP 503), so a
    block that fails all its retries is left for the next pass instead of ending the run."""
    cache = config.crawl_dir(crawl) / "blocks"

    def cached(index: int) -> bool:
        file, offset, length = table.location(index)
        return (cache / f"{file.removesuffix('.gz')}_{offset}_{length}.gz").is_file()

    def one(index: int) -> str | None:
        file, offset, length = table.location(index)
        try:
            data.read_block(file, offset, length, fetch=fetch_with_retries, crawl_id=crawl)
        except NETWORK_ERRORS as error:
            return f"block {index}: {error}"
        return None

    started = time.time()
    for attempt in range(1, PASSES + 1):
        missing = [index for index in indices if not cached(index)]
        print(f"  {crawl}: pass {attempt}, {len(indices) - len(missing)} of {len(indices)} blocks cached, "
              f"{len(missing)} to download ({time.time() - started:.0f} s)", flush=True)
        if not missing:
            return
        failures = 0
        with ThreadPoolExecutor(max_workers=WORKERS) as pool:
            for done, problem in enumerate(pool.map(one, missing), start=1):
                failures += problem is not None
                if done % 200 == 0:
                    print(f"    {done}/{len(missing)} tried, {failures} left for a later pass, {time.time() - started:.0f} s", flush=True)
        if failures:
            time.sleep(MAX_DELAY_S)
    left = sum(1 for index in indices if not cached(index))
    if left:
        raise SystemExit(f"{crawl}: {left} blocks could not be read; run the script again (the cache keeps the rest)")


def _cache_only(url: str, start: int, length: int) -> bytes:
    raise AssertionError(f"block not in the cache: {url}@{start}")


def read_blocks(crawl: str, table: crawlindex.BlockTable, indices: list[int]) -> Iterator[tuple[int, str]]:
    """Yield (block number, text) in order, from the cache that :func:`fill_cache` completed."""
    for index in indices:
        file, offset, length = table.location(index)
        yield index, data.read_block(file, offset, length, fetch=_cache_only, crawl_id=crawl)


def write_gzip_csv(path: Path, header: list[str], rows: list[list]) -> None:
    """Deterministic gzip CSV: same rows -> same bytes (no timestamp or file name in the header)."""
    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(header)
    writer.writerows(rows)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "wb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as packed:
        packed.write(buffer.getvalue().encode("utf-8"))


def load_table(crawl: str) -> crawlindex.BlockTable:
    path = config.crawl_dir(crawl) / config.CRAWL_BLOCK_TABLE
    if not path.is_file():
        raise SystemExit(f"missing {path}: download {config.crawl_index_url(crawl)}{config.CRAWL_BLOCK_TABLE} first")
    if sha256_file(path) != config.CRAWL_BLOCK_TABLES[crawl]:
        raise SystemExit(f"the block table of {crawl} does not match its pinned SHA-256")
    return crawlindex.load_block_table(path)


def blocks_read_for_v11() -> set[int]:
    """Random blocks of the November crawl that v1.1 read (the v1.1 hold-out came from them)."""
    with open(config.BUNDLED_DIR / f"commoncrawl_{NOVEMBER}_blocks.csv", encoding="utf-8", newline="") as handle:
        return {int(row["block"]) for row in csv.DictReader(handle) if row["kind"] == "random"}


def plan(tables: dict[str, crawlindex.BlockTable]) -> dict[str, dict[int, str]]:
    """Blocks to read per crawl, each with its kind. A block that is random and internationalised counts as random."""
    used = blocks_read_for_v11()
    near_v11 = used | {index - 1 for index in used} | {index + 1 for index in used}
    # more candidates than needed, so that dropping the neighbourhood of the v1.1 blocks leaves enough
    candidates = crawlindex.pick_random_blocks(len(tables[NOVEMBER]), NOVEMBER_RANDOM_BLOCKS + 50, seed=config.SEED + 1)
    november_random = sorted([index for index in candidates if index not in near_v11][:NOVEMBER_RANDOM_BLOCKS])
    october_random = crawlindex.pick_random_blocks(len(tables[OCTOBER]), OCTOBER_RANDOM_BLOCKS, seed=config.SEED + 2)
    kinds: dict[str, dict[int, str]] = {OCTOBER: {}, NOVEMBER: {}}
    for crawl, random_blocks in ((OCTOBER, october_random), (NOVEMBER, november_random)):
        for index in crawlindex.idn_blocks(tables[crawl], per_suffix=IDN_BLOCKS_PER_SUFFIX, seed=config.SEED):
            if crawl == NOVEMBER and index in near_v11:
                continue
            kinds[crawl][index] = "idn"
        for index in random_blocks:
            kinds[crawl][index] = "random"
    return kinds


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--plan", action="store_true", help="only print how many blocks would be read")
    parser.add_argument("--only", choices=("october", "november"), help="read and write the files of one crawl only")
    arguments = parser.parse_args()
    sys.stdout.reconfigure(errors="backslashreplace")

    tables = {crawl: load_table(crawl) for crawl in (OCTOBER, NOVEMBER)}
    kinds = plan(tables)
    wanted = {"october": (OCTOBER,), "november": (NOVEMBER,), None: (OCTOBER, NOVEMBER)}[arguments.only]
    for crawl in (OCTOBER, NOVEMBER):
        table, todo = tables[crawl], sorted(kinds[crawl])
        counts = {kind: sum(1 for value in kinds[crawl].values() if value == kind) for kind in ("random", "idn")}
        megabytes = sum(table.location(index)[2] for index in todo) / 1e6
        print(f"{crawl}: block table {len(table):,} blocks; to read: random {counts['random']}, "
              f"internationalised names {counts['idn']}, distinct {len(todo)} = {megabytes:.0f} MB")
    if arguments.plan:
        return 0

    started = time.time()
    for crawl in wanted:
        fill_cache(crawl, tables[crawl], sorted(kinds[crawl]))
    outputs: dict[str, list[list]] = {}
    for crawl in wanted:
        table, todo = tables[crawl], sorted(kinds[crawl])
        random_rows: list[list] = []
        idn_rows: list[list] = []
        for done, (index, text) in enumerate(read_blocks(crawl, table, todo), start=1):
            lines = list(crawlindex.parse_index_lines(text))
            pages = crawlindex.sample_block_pages(lines, deep_per_domain=DEEP_PER_DOMAIN)
            if kinds[crawl][index] == "random":
                random_rows.extend([page.url, page.kind, page.timestamp, page.domain_pages, index] for page in pages)
            else:
                idn_rows.extend(
                    [page.url, page.kind, page.timestamp, page.domain_pages, index]
                    for page in pages
                    if crawlindex.is_idn_site(features.parse_url(page.url).host)
                )
            if done % 100 == 0:
                print(f"  {crawl}: {done}/{len(todo)} blocks, {time.time() - started:.0f} s", flush=True)
        suffix = "_v12" if crawl == NOVEMBER else ""  # the November file of v1.1 keeps its name
        outputs[f"commoncrawl_{crawl}_random_pages{suffix}.csv.gz"] = sorted(random_rows)
        outputs[f"commoncrawl_{crawl}_idn_pages.csv.gz"] = sorted(idn_rows)

    for name, rows in outputs.items():
        write_gzip_csv(config.BUNDLED_DIR / name, HEADER, rows)
        print(f"{name}: {len(rows):,} rows, SHA-256 {sha256_file(config.BUNDLED_DIR / name)}")
    manifest = config.BUNDLED_DIR / "commoncrawl_v12_blocks.csv"
    with open(manifest, "w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(["crawl", "block", "kind", "file", "offset", "length"])
        for crawl in (OCTOBER, NOVEMBER):
            writer.writerows([crawl, index, kinds[crawl][index], *tables[crawl].location(index)] for index in sorted(kinds[crawl]))
    print(f"{manifest.name}: {sum(len(value) for value in kinds.values()):,} rows, SHA-256 {sha256_file(manifest)}")
    print(f"done in {time.time() - started:.0f} s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
