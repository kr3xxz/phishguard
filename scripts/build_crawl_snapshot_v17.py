"""One-time builder of the Common Crawl material for set G of v1.7 (``docs/BRIEF_V1_7.md``, section 3).

Read with HTTP range requests on the static index files of the December crawl, never a crawled page:

    ``commoncrawl_CC-MAIN-2026-51_random_pages_v17.csv.gz``  pages of 800 random December blocks, drawn from all blocks
    ``commoncrawl_distrusted_endings_v17.csv.gz``            sites under ``config.DISTRUSTED_ENDINGS`` from 300 random
                                                             December blocks of these endings that no version has read,
                                                             at most ten sites a block
    ``commoncrawl_v17_blocks.csv``                           every block that was read

F drew its random blocks only from blocks that no set had read and so had too few pages under the 143 endings
(D-138). These random blocks come from all blocks; a domain that a table already has is left out later, by
``holdout_v17.py``, instead of its block. No second crawl is asked of a site (N asked for one and so kept mostly sites
that last, which a rule about old names favours).

Usage (from the project folder):
    .venv\\Scripts\\python.exe -I scripts\\build_crawl_snapshot_v17.py --plan     # show what would be read
    .venv\\Scripts\\python.exe -I scripts\\build_crawl_snapshot_v17.py            # read and write the files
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
RANDOM_BLOCKS, ENDING_BLOCKS, SITES_PER_BLOCK = 800, 300, 10
RANDOM_PAGES = f"commoncrawl_{DECEMBER}_random_pages_v17.csv.gz"
SITES = "commoncrawl_distrusted_endings_v17.csv.gz"
MANIFEST = "commoncrawl_v17_blocks.csv"
SITES_HEADER = ["ending", "name", "url", "kind", "timestamp", "domain_pages", "block"]


def used_blocks() -> set[int]:
    """Every December block that an earlier version has read."""
    used: set[int] = set()
    for name in ("commoncrawl_v14_blocks.csv", "commoncrawl_v15_blocks.csv", "commoncrawl_v16_blocks.csv"):
        with open(config.BUNDLED_DIR / name, encoding="utf-8", newline="") as handle:
            used |= {int(row["block"]) for row in csv.DictReader(handle) if row["crawl"] == DECEMBER}
    return used


def ending_pool(table: crawlindex.BlockTable) -> list[int]:
    """Every December block that can hold a name under one of the 143 endings."""
    prefixes = [",".join(reversed(ending.split("."))) + "," for ending in sorted(config.DISTRUSTED_ENDINGS)]
    return sorted(set().union(*(set(table.blocks_for_prefix(prefix)) for prefix in prefixes)))


def choose(table: crawlindex.BlockTable, used: set[int]) -> tuple[list[int], list[int]]:
    rng = random.Random(f"{config.SEED}:v1.7")
    randoms = sorted(rng.sample(range(len(table)), RANDOM_BLOCKS))
    pool = [index for index in ending_pool(table) if index not in used and index not in set(randoms)]
    return randoms, sorted(rng.sample(pool, ENDING_BLOCKS))


def sites(text: str) -> dict[str, dict[str, tuple[str, str]]]:
    """name -> {address: (kind, time)} for every successfully crawled HTML page under one of the 143 endings."""
    found: dict[str, dict[str, tuple[str, str]]] = defaultdict(dict)
    for line in crawlindex.parse_index_lines(text):
        if line.status != 200 or not line.html:
            continue
        check = features.validate_url(line.url)
        if not check.ok:
            continue
        parsed = features.parse_url(check.url)
        if features.is_ip_host(parsed.host):
            continue
        _, domain, ending = features.read_host(parsed.host)
        name = f"{domain}.{ending}"
        if not domain or ending not in config.DISTRUSTED_ENDINGS or features.host_registered_domain(parsed.host) != name:
            continue  # a tenant of a platform is not a site of its own ending
        root = parsed.path in ("", "/") and not parsed.query
        own = features.strip_www(parsed.host) == name
        found[name].setdefault(check.url, ("home" if root and own else "root" if root else "deep", line.timestamp))
    return found


def one_page(pages: dict[str, tuple[str, str]]) -> tuple[str, str, str]:
    """(address, kind, time) of the page that stands for a site; ties are broken by a hash, not by the alphabet."""
    order = {"home": 0, "root": 1, "deep": 2}
    url = min(pages, key=lambda u: (order[pages[u][0]], crawlindex._spread(u)))
    return url, *pages[url]


def main() -> int:
    sys.stdout.reconfigure(errors="backslashreplace")
    december = v12.load_table(DECEMBER)
    used = used_blocks()
    randoms, endings = choose(december, used)
    already = sum(1 for index in randoms if index in used)
    size = sum(december.location(index)[2] for index in (*randoms, *endings)) / 1e6
    print(f"to read: {len(randoms)} random December blocks ({already} of them read before), {len(endings)} unread blocks of the endings, {size:.0f} MB", flush=True)
    if "--plan" in sys.argv[1:]:
        return 0
    started = time.time()
    v12.fill_cache(DECEMBER, december, sorted({*randoms, *endings}))
    rows: list[list] = []
    for index, text in v12.read_blocks(DECEMBER, december, randoms):
        pages = crawlindex.sample_block_pages(crawlindex.parse_index_lines(text), deep_per_domain=v12.DEEP_PER_DOMAIN)
        rows.extend([page.url, page.kind, page.timestamp, page.domain_pages, index] for page in pages)
    kept: dict[str, list] = {}
    for index, text in v12.read_blocks(DECEMBER, december, endings):
        found = sites(text)
        for name in sorted(found, key=crawlindex._spread)[:SITES_PER_BLOCK]:
            if name not in kept:
                url, kind, timestamp = one_page(found[name])
                kept[name] = [features.read_host(name)[2], name, url, kind, timestamp, len(found[name]), index]
    for name, header, content in ((RANDOM_PAGES, v12.HEADER, rows), (SITES, SITES_HEADER, list(kept.values()))):
        path = config.BUNDLED_DIR / name
        v12.write_gzip_csv(path, header, sorted(content))
        print(f"{name}: {len(content):,} rows, SHA-256 {sha256_file(path)}")
    with open(config.BUNDLED_DIR / MANIFEST, "w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(["crawl", "block", "kind", "file", "offset", "length"])
        writer.writerows([DECEMBER, index, "random", *december.location(index)] for index in randoms)
        writer.writerows([DECEMBER, index, "distrusted_ending", *december.location(index)] for index in endings)
    print(f"done in {time.time() - started:.0f} s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
