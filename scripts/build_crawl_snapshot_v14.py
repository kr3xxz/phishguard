"""One-time builder of the Common Crawl material that v1.4 adds to ``bundled/``.

Reads 800 random blocks of the static index files of the December 2026 crawl (``CC-MAIN-2026-51``)
with HTTP range requests, as many as v1.3 read of September: never the rate-limited CDX API, never a
crawled page. The pages are evaluation data only: the legitimate pool of the December set.

    ``commoncrawl_CC-MAIN-2026-51_random_pages.csv.gz``   the sampled pages
    ``commoncrawl_v14_blocks.csv``                        every block that was read

Blocks are cached under ``data/raw/commoncrawl/CC-MAIN-2026-51/blocks``, so an interrupted run resumes
and a second run needs no network. The reading and writing functions are those of
``build_crawl_snapshot_v12.py``. The block table (``cluster.idx``) has to be there already.

Usage (from the project folder):
    .venv\\Scripts\\python.exe -I scripts\\build_crawl_snapshot_v14.py --plan   # show what would be read
    .venv\\Scripts\\python.exe -I scripts\\build_crawl_snapshot_v14.py
"""

from __future__ import annotations

import csv
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))  # the v1.2 builder lies next to this file

import build_crawl_snapshot_v12 as v12  # noqa: E402

from phishguard import config, crawlindex  # noqa: E402
from phishguard.integrity import sha256_file  # noqa: E402

DECEMBER = config.HOLDOUT_DECEMBER_CRAWL_ID
RANDOM_BLOCKS = 800
MANIFEST = "commoncrawl_v14_blocks.csv"


def main() -> int:
    sys.stdout.reconfigure(errors="backslashreplace")
    table = v12.load_table(DECEMBER)
    blocks = crawlindex.pick_random_blocks(len(table), RANDOM_BLOCKS, seed=config.SEED + 6)
    print(f"{DECEMBER}: block table {len(table):,} blocks; to read: {len(blocks)} random blocks = {sum(table.location(index)[2] for index in blocks) / 1e6:.0f} MB")
    if "--plan" in sys.argv[1:]:
        return 0
    started = time.time()
    v12.fill_cache(DECEMBER, table, blocks)
    rows: list[list] = []
    for index, text in v12.read_blocks(DECEMBER, table, blocks):
        pages = crawlindex.sample_block_pages(crawlindex.parse_index_lines(text), deep_per_domain=v12.DEEP_PER_DOMAIN)
        rows.extend([page.url, page.kind, page.timestamp, page.domain_pages, index] for page in pages)
    path = config.BUNDLED_DIR / config.BUNDLED_RANDOM_PAGES_DECEMBER
    v12.write_gzip_csv(path, v12.HEADER, sorted(rows))
    print(f"{path.name}: {len(rows):,} rows, SHA-256 {sha256_file(path)}")
    with open(config.BUNDLED_DIR / MANIFEST, "w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(["crawl", "block", "kind", "file", "offset", "length"])
        writer.writerows([DECEMBER, index, "random", *table.location(index)] for index in blocks)
    print(f"done in {time.time() - started:.0f} s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
