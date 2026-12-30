"""One-time builder of the Common Crawl material that v1.3 adds to ``bundled/``.

Like the builders of v1.1 and v1.2 (kept unchanged as the record of how their bundles were made),
this reads blocks of the static index files of a pinned crawl with HTTP range requests: never the
rate-limited CDX API, never a crawled page. Three crawls are read, each for one purpose only:

* September 2026 (``CC-MAIN-2026-39``), evaluation data
    ``commoncrawl_CC-MAIN-2026-39_random_pages.csv.gz``      random blocks: the legitimate pool of
                                                             the fresh hold-out of v1.3
* November 2026 (``CC-MAIN-2026-47``, the crawl of all training additions), training data
    ``commoncrawl_CC-MAIN-2026-47_random_pages_v13.csv.gz``  random blocks that neither v1.1 nor
                                                             v1.2 read (nor the neighbours of the
                                                             v1.1 blocks): more long-tail pages
* August 2026 (``CC-MAIN-2026-34``), training data
    ``commoncrawl_CC-MAIN-2026-34_random_pages.csv.gz``      random blocks: long-tail pages of a
                                                             second crawl month

``commoncrawl_v13_blocks.csv`` lists every block that was read. Blocks are cached under
``data/raw/commoncrawl/<crawl>/blocks``, so an interrupted run resumes and a second run needs no
network. The reading and writing functions are those of ``build_crawl_snapshot_v12.py``.

Usage (from the project folder):
    .venv\\Scripts\\python.exe -I scripts\\build_crawl_snapshot_v13.py --plan              # show what would be read
    .venv\\Scripts\\python.exe -I scripts\\build_crawl_snapshot_v13.py --only september    # one crawl
    .venv\\Scripts\\python.exe -I scripts\\build_crawl_snapshot_v13.py                     # all three, and the block list
"""

from __future__ import annotations

import argparse
import csv
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))  # the v1.2 builder lies next to this file

import build_crawl_snapshot_v12 as v12  # noqa: E402

from phishguard import config, crawlindex  # noqa: E402
from phishguard.integrity import sha256_file  # noqa: E402

SEPTEMBER, NOVEMBER, AUGUST = config.HOLDOUT_V13_CRAWL_ID, config.CRAWL_ID, config.TRAINING_V13_CRAWL_ID
CRAWLS = (SEPTEMBER, NOVEMBER, AUGUST)
SEPTEMBER_RANDOM_BLOCKS = 800
NOVEMBER_RANDOM_BLOCKS = 2800
AUGUST_RANDOM_BLOCKS = 1400
OUTPUTS = {
    SEPTEMBER: config.BUNDLED_RANDOM_PAGES_SEPTEMBER,
    NOVEMBER: config.BUNDLED_RANDOM_PAGES_V13,
    AUGUST: config.BUNDLED_RANDOM_PAGES_AUGUST,
}
MANIFEST = "commoncrawl_v13_blocks.csv"


def blocks_read_before() -> tuple[set[int], set[int]]:
    """(random blocks of November that v1.1 read, November blocks of any kind that v1.2 read)."""
    v11 = v12.blocks_read_for_v11()
    with open(config.BUNDLED_DIR / "commoncrawl_v12_blocks.csv", encoding="utf-8", newline="") as handle:
        earlier = {int(row["block"]) for row in csv.DictReader(handle) if row["crawl"] == NOVEMBER}
    return v11, earlier


def plan(tables: dict[str, crawlindex.BlockTable]) -> dict[str, list[int]]:
    """The random blocks to read per crawl, in ascending order.

    November: none that v1.1 read at random or that lies next to one (their pages are the long-tail
    validation set), and none that v1.2 read (their pages are training data already).
    """
    v11, earlier = blocks_read_before()
    avoid = v11 | {index - 1 for index in v11} | {index + 1 for index in v11} | earlier
    # more candidates than needed, so that dropping the avoided blocks leaves enough
    candidates = crawlindex.pick_random_blocks(len(tables[NOVEMBER]), NOVEMBER_RANDOM_BLOCKS + 200, seed=config.SEED + 4)
    november = sorted([index for index in candidates if index not in avoid][:NOVEMBER_RANDOM_BLOCKS])
    if len(november) < NOVEMBER_RANDOM_BLOCKS:
        raise SystemExit(f"only {len(november)} free November blocks among the candidates")
    september = crawlindex.pick_random_blocks(len(tables[SEPTEMBER]), SEPTEMBER_RANDOM_BLOCKS, seed=config.SEED + 3)
    august = crawlindex.pick_random_blocks(len(tables[AUGUST]), AUGUST_RANDOM_BLOCKS, seed=config.SEED + 5)
    return {SEPTEMBER: september, NOVEMBER: november, AUGUST: august}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--plan", action="store_true", help="only print how many blocks would be read")
    parser.add_argument("--only", choices=("september", "november", "august"), help="read and write the file of one crawl only")
    arguments = parser.parse_args()
    sys.stdout.reconfigure(errors="backslashreplace")

    tables = {crawl: v12.load_table(crawl) for crawl in CRAWLS}
    blocks = plan(tables)
    for crawl in CRAWLS:
        megabytes = sum(tables[crawl].location(index)[2] for index in blocks[crawl]) / 1e6
        print(f"{crawl}: block table {len(tables[crawl]):,} blocks; to read: {len(blocks[crawl])} random blocks = {megabytes:.0f} MB")
    if arguments.plan:
        return 0

    wanted = {"september": (SEPTEMBER,), "november": (NOVEMBER,), "august": (AUGUST,), None: CRAWLS}[arguments.only]
    started = time.time()
    for crawl in wanted:
        v12.fill_cache(crawl, tables[crawl], blocks[crawl])
    for crawl in wanted:
        rows: list[list] = []
        for done, (index, text) in enumerate(v12.read_blocks(crawl, tables[crawl], blocks[crawl]), start=1):
            pages = crawlindex.sample_block_pages(crawlindex.parse_index_lines(text), deep_per_domain=v12.DEEP_PER_DOMAIN)
            rows.extend([page.url, page.kind, page.timestamp, page.domain_pages, index] for page in pages)
            if done % 200 == 0:
                print(f"  {crawl}: {done}/{len(blocks[crawl])} blocks, {time.time() - started:.0f} s", flush=True)
        path = config.BUNDLED_DIR / OUTPUTS[crawl]
        v12.write_gzip_csv(path, v12.HEADER, sorted(rows))
        print(f"{path.name}: {len(rows):,} rows, SHA-256 {sha256_file(path)}")
    if arguments.only is None or all((config.BUNDLED_DIR / name).is_file() for name in OUTPUTS.values()):
        manifest = config.BUNDLED_DIR / MANIFEST
        with open(manifest, "w", encoding="utf-8", newline="") as handle:
            writer = csv.writer(handle, lineterminator="\n")
            writer.writerow(["crawl", "block", "kind", "file", "offset", "length"])
            for crawl in CRAWLS:
                writer.writerows([crawl, index, "random", *tables[crawl].location(index)] for index in blocks[crawl])
        print(f"{manifest.name}: {sum(len(value) for value in blocks.values()):,} rows, SHA-256 {sha256_file(manifest)}")
    print(f"done in {time.time() - started:.0f} s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
