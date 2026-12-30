"""One-time builder of the Common Crawl material that v1.5 adds to ``bundled/``: evaluation data only.

December (``CC-MAIN-2026-51``) is still the newest crawl, and no training row comes from it. Read with HTTP
range requests on the static index files, never the rate-limited CDX API, never a crawled page:

    ``commoncrawl_CC-MAIN-2026-51_random_pages_v15.csv.gz``  pages of 800 random blocks that v1.4 did not read
    ``commoncrawl_CC-MAIN-2026-51_sold_endings.csv.gz``      home pages of names under ``config.SOLD_ENDINGS``
    ``commoncrawl_v15_blocks.csv``                           every block that was read

For the second file at most ``BLOCKS_PER_ENDING`` blocks are read for each ending (a seeded choice).
``domain_pages`` counts the pages of the name under the ending, not of the ending.

Usage (from the project folder):
    .venv\\Scripts\\python.exe -I scripts\\build_crawl_snapshot_v15.py --plan   # show what would be read
    .venv\\Scripts\\python.exe -I scripts\\build_crawl_snapshot_v15.py
"""

from __future__ import annotations

import csv
import random
import sys
import time
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))  # the v1.2 builder lies next to this file

import build_crawl_snapshot_v12 as v12  # noqa: E402

from phishguard import config, crawlindex, features  # noqa: E402
from phishguard.integrity import sha256_file  # noqa: E402

DECEMBER = config.HOLDOUT_DECEMBER_CRAWL_ID
RANDOM_BLOCKS = 800
BLOCKS_PER_ENDING = 12
MANIFEST = "commoncrawl_v15_blocks.csv"


def random_blocks(n_blocks: int, used: set[int]) -> list[int]:
    """800 seeded block numbers that are neither a used block nor its neighbour (a site can span two)."""
    near = used | {index - 1 for index in used} | {index + 1 for index in used}
    order = random.Random(config.SEED + 7).sample(range(n_blocks), RANDOM_BLOCKS + 50)
    return sorted([index for index in order if index not in near][:RANDOM_BLOCKS])


def ending_blocks(table: crawlindex.BlockTable) -> dict[int, str]:
    """Block number -> ending, at most ``BLOCKS_PER_ENDING`` for each sold ending."""
    chosen: dict[int, str] = {}
    for ending in sorted(config.SOLD_ENDINGS):
        blocks = list(table.blocks_for_prefix(",".join(reversed(ending.split("."))) + ","))
        for index in random.Random(f"{config.SEED}:{ending}").sample(blocks, min(BLOCKS_PER_ENDING, len(blocks))):
            chosen.setdefault(index, ending)
    return chosen


def sold_name(host: str) -> str | None:
    """``shop.name.uk.com`` -> ``name.uk.com``; None when the host is not under a sold ending."""
    labels = host.lower().strip(".").split(".")
    return ".".join(labels[-3:]) if len(labels) >= 3 and ".".join(labels[-2:]) in config.SOLD_ENDINGS else None


def home_pages(text: str) -> list[tuple[str, str, int]]:
    """(home page, time, pages of the name) for every name under a sold ending in one block."""
    pages: dict[str, dict[str, tuple[str, bool, str]]] = defaultdict(dict)
    for line in crawlindex.parse_index_lines(text):
        if line.status != 200 or not line.html:
            continue
        check = features.validate_url(line.url)
        if not check.ok:
            continue
        parsed = features.parse_url(check.url)
        name = sold_name(parsed.host)
        if name:
            pages[name].setdefault(check.url, (line.timestamp, parsed.path in ("", "/") and not parsed.query, features.strip_www(parsed.host)))
    rows = []
    for name, found in pages.items():
        roots = sorted(url for url, (_, is_root, host) in found.items() if is_root and host == name)
        if roots:
            rows.append((roots[0], found[roots[0]][0], len(found)))
    return rows


def main() -> int:
    sys.stdout.reconfigure(errors="backslashreplace")
    table = v12.load_table(DECEMBER)
    with open(config.BUNDLED_DIR / "commoncrawl_v14_blocks.csv", encoding="utf-8", newline="") as handle:
        used = {int(row["block"]) for row in csv.DictReader(handle)}
    chosen = random_blocks(len(table), used)
    endings = {index: ending for index, ending in ending_blocks(table).items() if index not in set(chosen)}
    size = sum(table.location(index)[2] for index in (*chosen, *endings)) / 1e6
    print(f"{DECEMBER}: to read: {len(chosen)} random blocks and {len(endings)} blocks of sold endings = {size:.0f} MB")
    if "--plan" in sys.argv[1:]:
        return 0
    started = time.time()
    v12.fill_cache(DECEMBER, table, sorted({*chosen, *endings}))
    rows: list[list] = []
    for index, text in v12.read_blocks(DECEMBER, table, chosen):
        pages = crawlindex.sample_block_pages(crawlindex.parse_index_lines(text), deep_per_domain=v12.DEEP_PER_DOMAIN)
        rows.extend([page.url, page.kind, page.timestamp, page.domain_pages, index] for page in pages)
    sold: dict[str, list] = {}  # one row per name: the block that shows most of its pages
    for index, text in v12.read_blocks(DECEMBER, table, sorted(endings)):
        for url, timestamp, count in home_pages(text):
            name = sold_name(features.parse_url(url).host)
            if name not in sold or count > sold[name][3]:
                sold[name] = [url, "root", timestamp, count, index]
    for name, content in ((config.BUNDLED_RANDOM_PAGES_V15, rows), (config.BUNDLED_SOLD_ENDINGS_V15, list(sold.values()))):
        path = config.BUNDLED_DIR / name
        v12.write_gzip_csv(path, v12.HEADER, sorted(content))
        print(f"{name}: {len(content):,} rows, SHA-256 {sha256_file(path)}")
    with open(config.BUNDLED_DIR / MANIFEST, "w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(["crawl", "block", "kind", "file", "offset", "length"])
        writer.writerows([DECEMBER, index, "random", *table.location(index)] for index in chosen)
        writer.writerows([DECEMBER, index, "sold_ending", *table.location(index)] for index in sorted(endings))
    print(f"done in {time.time() - started:.0f} s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
