"""One-time builder of the Common Crawl material that v1.6 adds to ``bundled/``.

Read with HTTP range requests on the static index files, never the rate-limited CDX API, never a crawled page:

    ``commoncrawl_CC-MAIN-2026-51_random_pages_v16.csv.gz``  pages of 800 random December blocks that no version has read
    ``commoncrawl_distrusted_endings_v16.csv.gz``            sites under ``config.DISTRUSTED_ENDINGS``
    ``commoncrawl_v16_blocks.csv``                           every block that was read

The second file is for ordinary sites under endings that phishing uses a lot, where "it was crawled, so it is
presumably legitimate" is a weaker argument than elsewhere. So a site is kept only when two crawls eight weeks apart
have seen it: for each December block of such an ending the October blocks with the same range of names are read as
well. Of each crawl one address is kept (the home page of the name, else another home page, else a deeper page) with
the number of pages seen. The role of a site is decided later, for a whole block at a time (``holdout_v16.py``).

Usage (from the project folder):
    .venv\\Scripts\\python.exe -I scripts\\build_crawl_snapshot_v16.py --plan      # show what would be read
    .venv\\Scripts\\python.exe -I scripts\\build_crawl_snapshot_v16.py --fetch december   # fill the cache only
    .venv\\Scripts\\python.exe -I scripts\\build_crawl_snapshot_v16.py --fetch october
    .venv\\Scripts\\python.exe -I scripts\\build_crawl_snapshot_v16.py             # write the files
"""

from __future__ import annotations

import bisect
import csv
import json
import random
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))  # the v1.2 builder lies next to this file

import build_crawl_snapshot_v12 as v12  # noqa: E402

from phishguard import config, crawlindex, features  # noqa: E402
from phishguard.integrity import sha256_file  # noqa: E402

DECEMBER, OCTOBER = config.HOLDOUT_DECEMBER_CRAWL_ID, config.HOLDOUT_V12_CRAWL_ID
RANDOM_BLOCKS = 800
#: Blocks read for an ending: more for those that phishing uses most.
MANY_BLOCKS, FEW_BLOCKS, MANY_FROM = 6, 3, 100
OCTOBER_BLOCKS_PER_BLOCK = 3
MANIFEST = "commoncrawl_v16_blocks.csv"
HEADER = ["ending", "name", "url", "kind", "timestamp", "domain_pages", "block", "october_url", "october_kind", "october_timestamp", "october_pages"]


def used_blocks() -> set[int]:
    """Every December block that an earlier version has read."""
    used: set[int] = set()
    for name in ("commoncrawl_v14_blocks.csv", "commoncrawl_v15_blocks.csv"):
        with open(config.BUNDLED_DIR / name, encoding="utf-8", newline="") as handle:
            used |= {int(row["block"]) for row in csv.DictReader(handle) if row["crawl"] == DECEMBER}
    return used


def prefix_of(ending: str) -> str:
    return ",".join(reversed(ending.split("."))) + ","


def ending_blocks(table: crawlindex.BlockTable, used: set[int]) -> dict[int, str]:
    """December block -> ending: a seeded choice for each ending, blocks that were read before left out."""
    training = json.loads((config.REPORTS_DIR / "v16_endings.json").read_text(encoding="utf-8"))["endings"]
    chosen: dict[int, str] = {}
    for ending in sorted(config.DISTRUSTED_ENDINGS):
        wanted = MANY_BLOCKS if training[ending]["training"]["phishing"] >= MANY_FROM else FEW_BLOCKS
        blocks = [index for index in table.blocks_for_prefix(prefix_of(ending)) if index not in used and index not in chosen]
        for index in random.Random(f"{config.SEED}:v1.6:{ending}").sample(blocks, min(wanted, len(blocks))):
            chosen[index] = ending
    return chosen


def random_blocks(n_blocks: int, taken: set[int]) -> list[int]:
    """800 seeded block numbers that are neither a taken block nor its neighbour (a site can span two)."""
    near = taken | {index - 1 for index in taken} | {index + 1 for index in taken}
    order = random.Random(config.SEED + 16).sample(range(n_blocks), RANDOM_BLOCKS + 100)
    return sorted([index for index in order if index not in near][:RANDOM_BLOCKS])


def same_range(december: crawlindex.BlockTable, index: int, october: crawlindex.BlockTable) -> list[int]:
    """The first October blocks that hold the names of one December block."""
    start = max(bisect.bisect_right(october.keys, december.first_key(index)) - 1, 0)
    stop = bisect.bisect_left(october.keys, december.first_key(index + 1)) if index + 1 < len(december) else len(october)
    return list(range(start, max(stop, start + 1)))[:OCTOBER_BLOCKS_PER_BLOCK]


def sites(text: str, ending: str) -> dict[str, dict[str, tuple[str, str]]]:
    """name -> {address: (kind, time)} for every successfully crawled HTML page under one ending."""
    labels = ending.count(".") + 2
    found: dict[str, dict[str, tuple[str, str]]] = defaultdict(dict)
    for line in crawlindex.parse_index_lines(text):
        if line.status != 200 or not line.html:
            continue
        check = features.validate_url(line.url)
        if not check.ok:
            continue
        parsed = features.parse_url(check.url)
        if features.is_ip_host(parsed.host) or not parsed.host.endswith("." + ending):
            continue
        name = ".".join(parsed.host.split(".")[-labels:])
        if features.host_registered_domain(parsed.host) != name:  # a tenant of a platform is not a site of its own ending
            continue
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
    december, october = v12.load_table(DECEMBER), v12.load_table(OCTOBER)
    used = used_blocks()
    endings = ending_blocks(december, used)
    randoms = random_blocks(len(december), used | set(endings))
    partners = {index: same_range(december, index, october) for index in endings}
    october_blocks = sorted({block for blocks in partners.values() for block in blocks})
    size = (sum(december.location(index)[2] for index in (*endings, *randoms)) + sum(october.location(index)[2] for index in october_blocks)) / 1e6
    print(f"to read: December {len(randoms)} random blocks and {len(endings)} blocks of {len(set(endings.values()))} endings, October {len(october_blocks)} blocks, {size:.0f} MB in all", flush=True)
    if "--plan" in sys.argv[1:]:
        return 0
    started = time.time()
    wanted = sys.argv[sys.argv.index("--fetch") + 1] if "--fetch" in sys.argv[1:] else "all"
    if wanted in ("december", "all"):
        v12.fill_cache(DECEMBER, december, sorted({*endings, *randoms}))
    if wanted in ("october", "all"):
        v12.fill_cache(OCTOBER, october, october_blocks)
    if wanted != "all":
        print(f"cache filled in {time.time() - started:.0f} s")
        return 0

    rows: list[list] = []
    for index, text in v12.read_blocks(DECEMBER, december, randoms):
        pages = crawlindex.sample_block_pages(crawlindex.parse_index_lines(text), deep_per_domain=v12.DEEP_PER_DOMAIN)
        rows.extend([page.url, page.kind, page.timestamp, page.domain_pages, index] for page in pages)
    old_text = dict(v12.read_blocks(OCTOBER, october, october_blocks))
    kept: dict[str, list] = {}  # one row a name: the December block that shows most of its pages
    seen: set[str] = set()
    for index, text in v12.read_blocks(DECEMBER, december, sorted(endings)):
        ending = endings[index]
        now, before = sites(text, ending), defaultdict(dict)
        for block in partners[index]:
            for name, pages in sites(old_text[block], ending).items():
                before[name].update(pages)
        seen |= set(now)
        for name in now.keys() & before.keys():
            url, kind, timestamp = one_page(now[name])
            if name not in kept or len(now[name]) > kept[name][5]:
                kept[name] = [ending, name, url, kind, timestamp, len(now[name]), index, *one_page(before[name]), len(before[name])]
    for name, header, content in ((config.BUNDLED_RANDOM_PAGES_V16, v12.HEADER, rows), (config.BUNDLED_DISTRUSTED_V16, HEADER, list(kept.values()))):
        path = config.BUNDLED_DIR / name
        v12.write_gzip_csv(path, header, sorted(content))
        print(f"{name}: {len(content):,} rows, SHA-256 {sha256_file(path)}")
    kinds = Counter(row[3] for row in kept.values())
    print(f"sites under distrusted endings: {len(seen):,} in the December blocks, {len(kept):,} of them in October as well ({dict(kinds)}), {len({row[0] for row in kept.values()})} endings")
    with open(config.BUNDLED_DIR / MANIFEST, "w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(["crawl", "block", "kind", "file", "offset", "length"])
        writer.writerows([DECEMBER, index, "random", *december.location(index)] for index in randoms)
        writer.writerows([DECEMBER, index, "distrusted_ending", *december.location(index)] for index in sorted(endings))
        writer.writerows([OCTOBER, index, "distrusted_ending", *october.location(index)] for index in october_blocks)
    print(f"done in {time.time() - started:.0f} s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
