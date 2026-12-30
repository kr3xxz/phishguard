"""One-time build of the bundled lists of names that were on the web months before (v1.7, docs/PROGRESS.md).

    .venv\\Scripts\\python.exe -I scripts\\build_known_names_v17.py graph   # names the domain graph of May to July 2026 has (phase A)
    .venv\\Scripts\\python.exe -I scripts\\build_known_names_v17.py july    # names the crawl of July 2026 fetched (phase A2)

Both read public files of Common Crawl once; nothing that an address names is ever fetched. A read that
stopped goes on where it stopped. The result is written into bundled/ and pinned in known_names.py.
"""

from __future__ import annotations

import json
import sys
import time

from phishguard import config, crawlindex, known_names


def main() -> int:
    what = sys.argv[1] if len(sys.argv) > 1 else ""
    started = time.time()
    if what == "graph":
        known_names.download_graph()
        report = known_names.build_known_names(known_names.GRAPH_PATH, config.BUNDLED_DIR / known_names.BUNDLED_FILENAME, config.DISTRUSTED_ENDINGS)
    elif what == "july":
        crawl = config.KNOWN_V17_CRAWL_ID
        table = crawlindex.load_block_table(config.crawl_dir(crawl) / config.CRAWL_BLOCK_TABLE)
        found = known_names.read_fetched_names(table, config.DISTRUSTED_ENDINGS, crawl_id=crawl, progress_dir=config.crawl_dir(crawl) / "fetched_names_progress", workers=4,
                                               log=lambda text: print(text, flush=True))
        names = found.pop("names")
        target = config.BUNDLED_DIR / known_names.FETCHED_FILENAME
        report = {**found, "names": len(names), "sha256": known_names.write_known_names(names, target)}
    else:
        print(__doc__)
        return 2
    report["seconds"] = round(time.time() - started)
    print(json.dumps(report, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
