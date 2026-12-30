"""Build the three evaluation sets of v1.5 and say which SHA-256 to pin in ``config.py``.

Usage from the project folder:  .venv\\Scripts\\python.exe -I scripts\\build_holdout_v15.py
"""

from __future__ import annotations

import json

from phishguard import config
from phishguard.holdout_v15 import FILENAME, METAMASK_FILENAME, SOLD_FILENAME, prepare_holdout_v15


def main() -> int:
    report = prepare_holdout_v15()
    for pin, name in (("HOLDOUT_V15_SHA256", FILENAME), ("SOLD_ENDINGS_V15_SHA256", SOLD_FILENAME), ("METAMASK_DECEMBER_V15_SHA256", METAMASK_FILENAME)):
        print(f"{pin} = {report['files'][name]['sha256']!r}" + (" (pinned)" if getattr(config, pin) else " (NOT PINNED YET)"))
    print(json.dumps({"s": report["s"], "phishing domains available for E": report["e"]["phishing_domains_available"], "available": report["e"]["available"]}, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
