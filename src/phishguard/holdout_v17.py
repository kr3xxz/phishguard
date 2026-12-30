"""Set G of v1.7 (``docs/BRIEF_V1_7.md``, section 3), frozen before any version scored it.

- **phishing**: every registered domain that CERT Polska first listed between 1 and 22 December 2026, that is in no
  table, in no set (E and F among them) and on no other phishing list: the reserve that E and F left, all of it.
- **pages**: ordinary root pages of random December blocks drawn from all blocks; a domain that a table, a set or a
  list has is left out instead of its block (F drew only from unread blocks, D-138).
- **endings**: ordinary sites under the 143 distrusted endings, the home page of each, from random December blocks of
  these endings that no version had read; no second crawl asked for.
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Callable, Iterable
from pathlib import Path

import numpy as np
import pandas as pd

from phishguard import config, data, holdout, holdout_v15, holdout_v16
from phishguard.features import host_registered_domain, parse_url, read_host
from phishguard.integrity import sha256_file

FILENAME = "holdout_v17.csv"
REPORT = "holdout_v17.json"
SEED = config.SEED + 50
PAGES = 6_000
#: Every free home page of the 300 blocks: they hold 1,290 home pages, fewer than the 2,000 that were hoped for
#: (decided from the counts of the snapshot, before G was built or scored).
ENDINGS: int | None = None
PAGES_FILE = config.BUNDLED_RANDOM_PAGES_V17
SITES_FILE = config.BUNDLED_DISTRUSTED_V17
SHA256 = "2e27af7175ec2dcf1b20a7c630e6b06044d926f75c9834cebf0bdf3c107d3e1c"  # frozen 2026-12-22, before any version scored it
#: Tables that G avoids besides the splits and the sets before v1.6 (``holdout_v16.known_domains``).
EARLIER_TABLES = (*holdout_v16.EARLIER_TABLES, "holdout_v16", "distrusted_endings_v16", "lure_names_v16")
COLUMNS = ["url", "label", "source", "domain", "part"]


def known_domains(processed_dir: Path, bundled_dir: Path | None = None) -> set[str]:
    """Registered domains of every table and set before G, and every site of the two snapshots of v1.6."""
    known = holdout_v16.known_domains(processed_dir)
    for name in EARLIER_TABLES:
        if not (processed_dir / f"{name}.csv").is_file():
            raise FileNotFoundError(f"{name}.csv is missing: set G is built after every other table, because it has to avoid their registered domains")
        known |= set(data.load_table(name, processed_dir)["domain"].astype(str))
    return known | set(holdout_v16.load_sites(bundled_dir)["name"])


def _shuffled(frame: pd.DataFrame, seed: int) -> pd.DataFrame:
    return frame.iloc[np.random.default_rng(seed).permutation(len(frame))]


def build_phishing(cert: pd.DataFrame, unusable: set[str], *, seed: int) -> pd.DataFrame:
    """One host of every free registered domain that the list first named from ``HOLDOUT_V15_FROM`` on, as its bare address."""
    late = cert.loc[cert["first"] >= config.HOLDOUT_V15_FROM, "host"]
    pool = holdout_v15._one_host_per_domain([host for host in late if holdout_v16.is_free(host, unusable)], seed)
    return pd.DataFrame({"url": [f"https://{host}/" for host in pool["host"]], "label": 1, "source": "cert_polska", "domain": pool["domain"].to_numpy(), "part": "phishing"})


def build_pages(pages: pd.DataFrame, unusable: set[str], n: int, *, seed: int) -> pd.DataFrame:
    """``n`` root pages of different free registered domains, chosen with ``seed``."""
    roots = pages[pages["kind"] == "root"]
    hosts = [parse_url(url).host for url in roots["url"]]
    free = roots[[holdout_v16.is_free(host, unusable) for host in hosts]]
    free = free.assign(domain=[host_registered_domain(parse_url(url).host) for url in free["url"]])
    free = _shuffled(free, seed).drop_duplicates("domain")
    if len(free) < n:
        raise ValueError(f"too few ordinary pages for set G: {len(free):,} free root pages, {n:,} wanted")
    take = free.head(n)
    return pd.DataFrame({"url": take["url"].to_numpy(), "label": 0, "source": "commoncrawl", "domain": take["domain"].to_numpy(), "part": "pages"})


def build_endings(sites: pd.DataFrame, unusable: set[str], n: int | None, *, seed: int) -> pd.DataFrame:
    """Home pages of different free sites under the distrusted endings: all of them, or ``n`` chosen with ``seed``."""
    homes = sites[(sites["kind"] == "home") & ~sites["name"].isin(unusable)]
    homes = _shuffled(homes, seed).drop_duplicates("name")
    n = len(homes) if n is None else n
    if len(homes) < n:
        raise ValueError(f"too few ordinary sites under the distrusted endings for set G: {len(homes):,} free home pages, {n:,} wanted")
    take = homes.head(n)
    return pd.DataFrame({"url": take["url"].to_numpy(), "label": 0, "source": "commoncrawl_endings", "domain": take["name"].to_numpy(), "part": "endings"})


def _under(domains: Iterable[str]) -> int:
    return sum(read_host(domain)[2] in config.DISTRUSTED_ENDINGS for domain in domains)


def prepare_holdout_v17(
    raw_dir: Path = config.RAW_DIR,
    processed_dir: Path = config.PROCESSED_DIR,
    reports_dir: Path = config.REPORTS_DIR,
    bundled_dir: Path | None = None,
    log: Callable[[str], None] = print,
) -> dict:
    """Build G and its report. A set that differs from the frozen one stops the build before a file changes."""
    raw_dir, processed_dir, reports_dir = Path(raw_dir), Path(processed_dir), Path(reports_dir)
    known = known_domains(processed_dir, bundled_dir)
    cert = holdout_v15.load_cert_polska(bundled_dir)
    lists = holdout_v16.other_lists(raw_dir)
    listed = lists | set(cert["domain"])  # an ordinary page must be on no list of any date
    phishing = build_phishing(cert, known | lists, seed=SEED)
    pages = build_pages(holdout.load_bundled(PAGES_FILE, bundled_dir), known | listed, PAGES, seed=SEED)
    endings = build_endings(holdout.load_bundled(SITES_FILE, bundled_dir), known | listed | set(pages["domain"]), ENDINGS, seed=SEED)
    frame = pd.concat([phishing, pages, endings], ignore_index=True)[COLUMNS]
    if not frame["domain"].is_unique:
        raise ValueError("set G holds a registered domain twice")

    processed_dir.mkdir(parents=True, exist_ok=True)
    trial = processed_dir / (FILENAME + ".partial")
    try:
        frame.to_csv(trial, index=False, encoding="utf-8", lineterminator="\n")
        digest = sha256_file(trial)
        if SHA256 and digest != SHA256:
            raise data.HashMismatchError(f"{FILENAME} would have SHA-256 {digest}, but the frozen set is {SHA256}. It is evaluation data: it must not change after it was frozen.")
        trial.replace(processed_dir / FILENAME)
    finally:
        trial.unlink(missing_ok=True)

    report = {
        "rows": int(len(frame)), "sha256": digest, "phishing_listed_from": config.HOLDOUT_V15_FROM,
        "parts": {part: int(count) for part, count in frame["part"].value_counts().sort_index().items()},
        "under_the_143_endings": {"phishing": _under(phishing["domain"]), "pages": _under(pages["domain"]), "endings": int(len(endings))},
        "endings_most_common": dict(Counter(read_host(domain)[2] for domain in endings["domain"]).most_common(15)),
        "excluded_domains_of_tables_sets_and_snapshots": len(known), "excluded_domains_of_other_phishing_lists": len(lists),
    }
    reports_dir.mkdir(parents=True, exist_ok=True)
    (reports_dir / REPORT).write_text(json.dumps(report, indent=2), encoding="utf-8", newline="\n")
    log(f"[data] {FILENAME}: {len(frame):,} rows ({report['parts']}), SHA-256 {digest[:16]}...")
    return report
