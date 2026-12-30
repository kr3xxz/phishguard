"""One-time build of the lists of names that the crawls of August to November 2026 fetched (v1.8, candidate 2 of the brief).

    .venv\\Scripts\\python.exe -I scripts\\build_known_names_v18.py crawl CC-MAIN-2026-34   # one crawl, into data/raw/commoncrawl/<crawl>/
    .venv\\Scripts\\python.exe -I scripts\\build_known_names_v18.py union                   # July's list and the four, into bundled/

A crawl is read as July's was (``build_known_names_v17.py july``): every index block that can hold a name under the 143
distrusted endings, once, keeping the registered domains with a capture answered 200. Its block table must be the pinned
one. A read that stopped goes on where it stopped. Nothing that an address names is ever fetched.
"""

from __future__ import annotations

import gzip
import json
import sys
import time

from phishguard import config, crawlindex, known_names
from phishguard.integrity import sha256_file

LATER_CRAWLS = ("CC-MAIN-2026-34", "CC-MAIN-2026-39", "CC-MAIN-2026-43", "CC-MAIN-2026-47")
#: The lists as they were read on 2026-12-22 (8.15, 8.19, 8.39 and 8.64 GB of index lines): the union is made only from these.
LATER_SHA256 = {
    "CC-MAIN-2026-34": "8fc1a730b6ef1077696046342b71b8952e83d3713b597612646b2d3717b19572",
    "CC-MAIN-2026-39": "7141ffa9c497666c0e784e2296941fa949965c85a21ac3386b7ee7bc496f2523",
    "CC-MAIN-2026-43": "83d05141760b5fd6bdd35a08a30694b95b533dfa9b1c20ad68c4b5237deeb367",
    "CC-MAIN-2026-47": "166cf41d4b7a5ad9b138fca339a72cac7878f4261aa57240f340bf6674953282",
}


def raw_list(crawl: str):
    return config.crawl_dir(crawl) / "fetched_names_v18.txt.gz"


def main() -> int:
    what = sys.argv[1] if len(sys.argv) > 1 else ""
    started = time.time()
    if what == "crawl" and len(sys.argv) > 2 and sys.argv[2] in LATER_CRAWLS:
        crawl = sys.argv[2]
        path = config.crawl_dir(crawl) / config.CRAWL_BLOCK_TABLE
        if sha256_file(path) != config.CRAWL_BLOCK_TABLES[crawl]:
            raise SystemExit(f"{path} is not the pinned block table of {crawl}")
        table = crawlindex.load_block_table(path)
        found = known_names.read_fetched_names(table, config.DISTRUSTED_ENDINGS, crawl_id=crawl, progress_dir=config.crawl_dir(crawl) / "fetched_names_progress_v18",
                                               workers=4, log=lambda text: print(text, flush=True))
        names = found.pop("names")
        report = {"crawl": crawl, **found, "names": len(names), "sha256": known_names.write_known_names(names, raw_list(crawl))}
    elif what == "union":
        names = set(gzip.decompress((config.BUNDLED_DIR / known_names.FETCHED_FILENAME).read_bytes()).decode().split())
        sizes = {"CC-MAIN-2026-30": len(names)}
        for crawl in LATER_CRAWLS:
            if sha256_file(raw_list(crawl)) != LATER_SHA256[crawl]:
                raise SystemExit(f"{raw_list(crawl)} is not the list that was read")
            part = set(gzip.decompress(raw_list(crawl).read_bytes()).decode().split())
            sizes[crawl] = len(part)
            names |= part
        report = {"lists": sizes, "names": len(names), "sha256": known_names.write_known_names(names, config.BUNDLED_DIR / known_names.UNION_FILENAME)}
    else:
        print(__doc__)
        return 2
    report["seconds"] = round(time.time() - started)
    print(json.dumps(report, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
