"""List the platform candidates of a file of phishing URLs: how the hosting list is kept current.

A candidate is a registered domain of the reference list (the 100,000 most used domains) under
which the file shows many different hosts, or many pages under few hosts, and which the hosting
list does not recognise (``phishguard.platforms``). Each candidate has to be decided once:

* a place where many people publish -> add it to ``config.USER_CONTENT_TENANT_DOMAINS`` (tenants
  live on its subdomains; the main host stays the company's own) or to a group of
  ``config.USER_CONTENT_GROUPS`` (pages of many authors under the main host as well);
* anything else -> add it to ``config.PLATFORM_REVIEWED`` with the reason.

Institutions (academic, school, government and military endings) are set aside by rule. Changing
the hosting list changes a feature value: it belongs to a new release with a new hold-out.

Usage (from the project folder):
    .venv\\Scripts\\python.exe -I scripts\\find_platforms.py                 # the training phishing file
    .venv\\Scripts\\python.exe -I scripts\\find_platforms.py --file new.txt  # any text file, one URL per line
    .venv\\Scripts\\python.exe -I scripts\\find_platforms.py --all           # also what is decided already

No URL of the file is opened, and nothing is looked up online. Do not point it at the newer
phishing file of this project: that file feeds evaluation data.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from phishguard import config, data, holdout, platforms


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--file", type=Path, help="text file with one URL per line (default: the older phishing file)")
    parser.add_argument("--all", action="store_true", help="also list institutions and reviewed candidates")
    arguments = parser.parse_args()
    sys.stdout.reconfigure(errors="backslashreplace")

    source = next(source for source in data.SOURCES if source.kind == "phishing_links")
    path = arguments.file or config.RAW_DIR / source.filename
    if not path.is_file():
        print(f"{path} not found (run `phishguard data` first, or give --file)")
        return 1
    popular = data.project_popular()
    if popular is None:
        print("the reference list of widely used domains is missing: run `phishguard data` first")
        return 1
    found = platforms.candidates(holdout.read_lines(path), popular)
    left = [candidate for candidate in found if not candidate.institution and candidate.domain not in config.PLATFORM_REVIEWED]
    print(f"{path.name}: {len(found)} candidates the hosting list does not recognise; "
          f"{sum(candidate.institution for candidate in found)} institutions (set aside by rule), "
          f"{sum(candidate.domain in config.PLATFORM_REVIEWED for candidate in found)} reviewed and not listed, {len(left)} to decide")
    for candidate in (found if arguments.all else left):
        state = "institution" if candidate.institution else ("reviewed: " + config.PLATFORM_REVIEWED[candidate.domain]
                                                               if candidate.domain in config.PLATFORM_REVIEWED else "TO DECIDE")
        print(f"  {candidate.domain:<30} rank {candidate.rank:>6}  hosts {candidate.hosts:>5}  URLs {candidate.urls:>6}  ({candidate.kind})  {state}")
    return 0 if not left else 2


if __name__ == "__main__":
    raise SystemExit(main())
