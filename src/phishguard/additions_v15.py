"""Training additions of v1.5: phishing domains from MetaMask's block list, state of 30 November 2026.

One host for each registered domain, as a bare address, because the list holds hosts only. A domain is
left out when any table, any fixed set, either of the other phishing lists or one of the evaluation sets of
v1.5 has it. Nothing of CERT Polska's list can get in: it is the independent judge (``holdout_v15.py``).
"""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path

import pandas as pd

from phishguard import config, data, holdout, holdout_v14, holdout_v15
from phishguard.features import host_registered_domain
from phishguard.integrity import sha256_file

STEM = "train_additions_v15"
REPORT = "train_additions_v15.json"
SEED = config.SEED + 23


def prepare_additions_v15(
    raw_dir: Path = config.RAW_DIR,
    processed_dir: Path = config.PROCESSED_DIR,
    reports_dir: Path = config.REPORTS_DIR,
    bundled_dir: Path | None = None,
    log: Callable[[str], None] = print,
) -> dict:
    """Build the table; one that differs from the pinned SHA-256 is refused before the file changes."""
    raw_dir, processed_dir, reports_dir = Path(raw_dir), Path(processed_dir), Path(reports_dir)
    for name in holdout_v15.FILENAMES:
        if not (processed_dir / name).is_file():
            raise FileNotFoundError(f"{name} is missing: the additions of v1.5 are built after the evaluation sets, because they have to avoid their domains")
    names = {source.kind: source.filename for source in data.SOURCES}
    taken = set(holdout_v15._tables(processed_dir)["domain"].astype(str)) | holdout_v14._set_domains()
    taken |= set(holdout_v15.load_cert_polska(bundled_dir)["domain"])
    for name in (holdout_v15.FILENAME, holdout_v15.METAMASK_FILENAME):
        taken |= set(pd.read_csv(processed_dir / name)["domain"])
    sold = set(pd.read_csv(processed_dir / holdout_v15.SOLD_FILENAME)["name"])
    hosts = [host for host in holdout_v15.load_metamask(raw_dir / names["metamask"]) if host_registered_domain(host) not in taken and holdout_v15.sold_name(host) not in sold]
    pool = holdout_v15._one_host_per_domain(hosts, SEED)
    chosen = pool.head(config.ADDITIONS_V15_ROWS)
    frame = pd.DataFrame({"url": [f"https://{host}/" for host in chosen["host"]], "label": 1, "source": "metamask", "domain": chosen["domain"]})
    frame = frame.sort_values("url", kind="stable").reset_index(drop=True)

    path = processed_dir / f"{STEM}.csv"
    trial = path.with_suffix(".partial")
    frame.to_csv(trial, index=False, encoding="utf-8", lineterminator="\n")
    digest = sha256_file(trial)
    if config.ADDITIONS_V15_SHA256 and digest != config.ADDITIONS_V15_SHA256:
        trial.unlink()
        raise data.HashMismatchError(f"{path.name} would have SHA-256 {digest}, but the pinned table is {config.ADDITIONS_V15_SHA256}")
    trial.replace(path)
    report = {"rows": len(frame), "sha256": digest, "domains_available": len(pool), "commit": config.METAMASK_COMMIT, "seed": SEED}
    reports_dir.mkdir(parents=True, exist_ok=True)
    (reports_dir / REPORT).write_text(json.dumps(report, indent=2), encoding="utf-8", newline="\n")
    log(f"[data] {path.name}: {len(frame):,} phishing domains of {len(pool):,} available, SHA-256 {digest[:16]}...")
    return report


def load(processed_dir: Path = config.PROCESSED_DIR) -> pd.DataFrame:
    """The table as it was built."""
    return holdout.load_holdout(processed_dir, f"{STEM}.csv")
