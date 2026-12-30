"""One-time builder of ``bundled/cert_polska_warning_list_2026-12-22.csv.gz``: evaluation data only.

The warning list of CERT Polska (https://cert.pl/en/warning-list/) names hosts of phishing, fake shops and
fake investment sites. It is published for anyone to use as a block list, changes every few minutes and has
no address for a past state. So the list as it was downloaded on 22 December 2026 is kept in this project as
hosts with the day of listing. No row of it may become training data (docs/BRIEF_V1_5.md, section 3). It is
not ours to publish again.

Usage:  .venv\\Scripts\\python.exe -I scripts\\build_certpl_snapshot.py <downloaded domains.json>
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import build_crawl_snapshot_v12 as v12  # noqa: E402

from phishguard import config  # noqa: E402
from phishguard.integrity import sha256_file  # noqa: E402


def main() -> int:
    entries = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    rows = sorted({(entry["DomainAddress"].strip().lower(), entry["InsertDate"][:10]) for entry in entries})
    path = config.BUNDLED_DIR / config.BUNDLED_CERT_POLSKA
    v12.write_gzip_csv(path, ["host", "listed"], [list(row) for row in rows])
    print(f"{path.name}: {len(rows):,} hosts, {rows and min(day for _, day in rows)} to {max(day for _, day in rows)}, SHA-256 {sha256_file(path)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
