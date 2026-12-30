"""Build the training additions of v1.5 and say which SHA-256 to pin in ``config.py``.

Usage from the project folder:  .venv\\Scripts\\python.exe -I scripts\\build_additions_v15.py
"""

from __future__ import annotations

from phishguard import config
from phishguard.additions_v15 import prepare_additions_v15


def main() -> int:
    report = prepare_additions_v15()
    print(f"ADDITIONS_V15_SHA256 = {report['sha256']!r}" + (" (pinned)" if config.ADDITIONS_V15_SHA256 else " (NOT PINNED YET)"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
