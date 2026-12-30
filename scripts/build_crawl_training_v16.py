"""One-time builder of the second crawl snapshot of v1.6: more ordinary sites under the endings that phishing uses most.

Training material only. The first snapshot (``build_crawl_snapshot_v16.py``) has 40 to 70 ordinary sites for an ending
such as ``.xyz``, where the training data holds thousands of phishing domains. For every distrusted ending with at least
100 phishing domains in the training data of 1.5 this script reads more December blocks, and the October blocks with the
same range of names; a site is kept when both crawls have seen it. A block is never one that was read before nor its
neighbour, so no site here can be a neighbour, in the alphabetical index, of a site that develops or judges v1.6.

    ``commoncrawl_distrusted_endings_more_v16.csv.gz``   the sites, in the columns of the first snapshot
    ``commoncrawl_v16_more_blocks.csv``                  every block that was read

Usage (from the project folder):
    .venv\\Scripts\\python.exe -I scripts\\build_crawl_training_v16.py --plan
    .venv\\Scripts\\python.exe -I scripts\\build_crawl_training_v16.py --fetch december   # fill the cache only
    .venv\\Scripts\\python.exe -I scripts\\build_crawl_training_v16.py --fetch october
    .venv\\Scripts\\python.exe -I scripts\\build_crawl_training_v16.py             # write the files
"""

from __future__ import annotations

import csv
import json
import random
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import build_crawl_snapshot_v12 as v12  # noqa: E402
import build_crawl_snapshot_v16 as v16  # noqa: E402

from phishguard import config, crawlindex  # noqa: E402
from phishguard.integrity import sha256_file  # noqa: E402

BLOCKS_PER_ENDING = 12
FILENAME = "commoncrawl_distrusted_endings_more_v16.csv.gz"
MANIFEST = "commoncrawl_v16_more_blocks.csv"


def heavy_endings() -> list[str]:
    training = json.loads((config.REPORTS_DIR / "v16_endings.json").read_text(encoding="utf-8"))["endings"]
    return [ending for ending in sorted(config.DISTRUSTED_ENDINGS) if training[ending]["training"]["phishing"] >= v16.MANY_FROM]


def more_blocks(table: crawlindex.BlockTable) -> dict[int, str]:
    """December block -> ending, seeded, away from every block that was read before and from each other's neighbours."""
    read = v16.used_blocks()
    with open(config.BUNDLED_DIR / v16.MANIFEST, encoding="utf-8", newline="") as handle:
        read |= {int(row["block"]) for row in csv.DictReader(handle) if row["crawl"] == v16.DECEMBER}
    near = read | {index - 1 for index in read} | {index + 1 for index in read}
    chosen: dict[int, str] = {}
    for ending in heavy_endings():
        blocks = [index for index in table.blocks_for_prefix(v16.prefix_of(ending)) if index not in near and index not in chosen]
        for index in random.Random(f"{config.SEED}:v1.6:more:{ending}").sample(blocks, min(BLOCKS_PER_ENDING, len(blocks))):
            chosen[index] = ending
    return chosen


def main() -> int:
    sys.stdout.reconfigure(errors="backslashreplace")
    december, october = v12.load_table(v16.DECEMBER), v12.load_table(v16.OCTOBER)
    endings = more_blocks(december)
    partners = {index: v16.same_range(december, index, october) for index in endings}
    october_blocks = sorted({block for blocks in partners.values() for block in blocks})
    size = (sum(december.location(index)[2] for index in endings) + sum(october.location(index)[2] for index in october_blocks)) / 1e6
    print(f"to read: December {len(endings)} blocks of {len(set(endings.values()))} endings, October {len(october_blocks)} blocks, {size:.0f} MB in all", flush=True)
    print("endings with fewer blocks than wanted:", {ending: n for ending, n in Counter(endings.values()).items() if n < BLOCKS_PER_ENDING}, flush=True)
    if "--plan" in sys.argv[1:]:
        return 0
    started = time.time()
    wanted = sys.argv[sys.argv.index("--fetch") + 1] if "--fetch" in sys.argv[1:] else "all"
    if wanted in ("december", "all"):
        v12.fill_cache(v16.DECEMBER, december, sorted(endings))
    if wanted in ("october", "all"):
        v12.fill_cache(v16.OCTOBER, october, october_blocks)
    if wanted != "all":
        print(f"cache filled in {time.time() - started:.0f} s")
        return 0

    old_text = dict(v12.read_blocks(v16.OCTOBER, october, october_blocks))
    kept: dict[str, list] = {}
    for index, text in v12.read_blocks(v16.DECEMBER, december, sorted(endings)):
        ending = endings[index]
        now, before = v16.sites(text, ending), defaultdict(dict)
        for block in partners[index]:
            for name, pages in v16.sites(old_text[block], ending).items():
                before[name].update(pages)
        for name in now.keys() & before.keys():
            url, kind, timestamp = v16.one_page(now[name])
            if name not in kept or len(now[name]) > kept[name][5]:
                kept[name] = [ending, name, url, kind, timestamp, len(now[name]), index, *v16.one_page(before[name]), len(before[name])]
    path = config.BUNDLED_DIR / FILENAME
    v12.write_gzip_csv(path, v16.HEADER, sorted(kept.values()))
    print(f"{FILENAME}: {len(kept):,} sites, SHA-256 {sha256_file(path)}")
    with open(config.BUNDLED_DIR / MANIFEST, "w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(["crawl", "block", "kind", "file", "offset", "length"])
        writer.writerows([v16.DECEMBER, index, "distrusted_ending", *december.location(index)] for index in sorted(endings))
        writer.writerows([v16.OCTOBER, index, "distrusted_ending", *october.location(index)] for index in october_blocks)
    print(f"done in {time.time() - started:.0f} s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
