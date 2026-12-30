"""Build and freeze the December set of v1.4 and, after it, the August table for the thresholds.

Neither belongs to ``phishguard data``: they are built once, from pinned files, after every other table,
because they have to avoid the registered domains of all of them. A second run gives the same bytes or
stops (``config.HOLDOUT_DECEMBER_SHA256``, ``config.LONGTAIL_AUGUST_SHA256``).

Usage from the project folder:  .venv\\Scripts\\python.exe -I scripts\\build_holdout_december.py
"""

from __future__ import annotations

from phishguard import config, data
from phishguard.holdout_december import prepare_holdout_december
from phishguard.months import prepare_longtail_august


def main() -> int:
    source = next(source for source in data.SOURCES if source.kind == "phishing_links_december")
    data.download_source(source)
    prepare_holdout_december()
    prepare_longtail_august()
    for name in ("HOLDOUT_DECEMBER_SHA256", "LONGTAIL_AUGUST_SHA256"):
        print(f"{name}: {'verified' if getattr(config, name) else 'NOT PINNED YET: put the value above into config.py'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
