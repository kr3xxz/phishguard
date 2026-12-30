"""The December set of v1.4: evaluation data that is later than everything the models learned from.

The first hold-out of v1.4 (``holdout_v14.py``) is made of what the project already had. It shares its
crawl month (November) with every training addition and most of its phishing with their source, the
older list, so it favours a model that learned more of the same (decisions D-085, D-091 and D-110).
This set shares neither:

* legitimate: home pages and a few other pages from random index blocks of the crawl of 1 to 14
  December 2026, in the numbers of the earlier hold-outs. No news: the domains of the news files are
  nearly used up, and the false alarms are on crawled pages;
* phishing: links of the December state of the newer list on registered domains that the older list
  does not name, as many as the bare links among them allow in the mix of the validation split.

No registered domain of any other table or set can occur. The rules for the rows are those of
``holdout.build_holdout``. The set is built once by ``scripts/build_holdout_december.py`` and frozen by
its SHA-256 in ``config.HOLDOUT_DECEMBER_SHA256``.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path

from phishguard import config, data, holdout, holdout_v14
from phishguard.integrity import sha256_file

FILENAME = "holdout_v14_december.csv"
REPORT = "holdout_v14_december.json"
SEED = config.SEED + 15
#: Tables whose registered domains the set must avoid, besides the three splits.
_EARLIER_TABLES = ("train_additions", "train_additions_v12", "holdout", "holdout_v12", "holdout_v13", "holdout_v14")


def phishing_rows(bare_links: int, share_bare: float) -> int:
    """The most phishing rows of which a share of ``share_bare`` (rounded as ``holdout`` rounds) are
    bare links when only ``bare_links`` exist, and never more than an ordinary hold-out has."""
    rows = config.HOLDOUT_DECEMBER_MAX_PHISHING
    if share_bare > 0:
        rows = min(rows, int(bare_links / share_bare) + 1)
    while rows > 0 and int(rows * share_bare + 0.5) > bare_links:
        rows -= 1
    return rows


def _bare_links(urls: list[str], known: set[str]) -> int:
    """How many bare links the pool of ``holdout.build_holdout`` will hold (its cap per site is taken
    after a seeded shuffle, so the count needs the same seed)."""
    pool = holdout._candidates(urls)
    pool = holdout._capped(holdout._shuffled(pool[~pool["domain"].isin(known)], SEED), config.HOLDOUT_PHISHING_PER_SITE, "site")
    return int((~pool["deep"].astype(bool)).sum())


def new_since_october(frame, raw_dir: Path = config.RAW_DIR):
    """Which rows are phishing on a registered domain that the October state of the same list did not
    name: links that were first listed after every list the project had used before (a boolean array)."""
    names = {source.kind: source.filename for source in data.SOURCES}
    october = holdout.registered_domains_of(holdout.read_lines(Path(raw_dir) / names["phishing_links_newer"]))
    return ((frame["label"] == 1) & ~frame["domain"].isin(october)).to_numpy()


def _known_domains(processed_dir: Path) -> set[str]:
    known: set[str] = set()
    for name in config.SPLIT_NAMES:
        known |= set(data.load_split(name, processed_dir)["domain"])
    for name in _EARLIER_TABLES:
        path = processed_dir / f"{name}.csv"
        if not path.is_file():
            raise FileNotFoundError(f"{path.name} is missing: the December set is built after every other table, because it has to avoid their registered domains")
        known |= set(data.load_table(name, processed_dir)["domain"])
    return known | holdout_v14._set_domains()


def prepare_holdout_december(
    raw_dir: Path = config.RAW_DIR,
    processed_dir: Path = config.PROCESSED_DIR,
    reports_dir: Path = config.REPORTS_DIR,
    bundled_dir: Path | None = None,
    log: Callable[[str], None] = print,
) -> dict:
    """Build the December set and its report. A result that differs from the frozen set is refused
    before anything is written."""
    raw_dir, processed_dir, reports_dir = Path(raw_dir), Path(processed_dir), Path(reports_dir)
    names = {source.kind: source.filename for source in data.SOURCES}
    older_domains = holdout.registered_domains_of(holdout.read_lines(raw_dir / names["phishing_links"]))
    phishing_urls = holdout.read_lines(raw_dir / names["phishing_links_december"])
    used = _known_domains(processed_dir)
    known = used | older_domains
    crawl_pages = holdout.load_bundled(config.BUNDLED_RANDOM_PAGES_DECEMBER, bundled_dir)
    crawl_pages["domain_pages"] = crawl_pages["domain_pages"].astype(int)

    share_bare = holdout.mix_of(data.load_split("validation", processed_dir)).phishing_bare
    phishing = phishing_rows(_bare_links(phishing_urls, known), share_bare)
    legitimate = config.HOLDOUT_DECEMBER_HOME_PAGES + config.HOLDOUT_DECEMBER_OTHER_PAGES
    mix = holdout.Mix(
        phishing=phishing / (phishing + legitimate), phishing_bare=share_bare,
        legitimate_bare=config.HOLDOUT_DECEMBER_HOME_PAGES / legitimate, legitimate_deep_news=0.0,
    )
    frame, stats = holdout.build_holdout(
        phishing_urls=phishing_urls, crawl_pages=crawl_pages, news_urls=[], known_domains=known, mix=mix, n_rows=phishing + legitimate, seed=SEED,
    )
    if stats["limited_by"]:
        raise ValueError(f"the pool of {stats['limited_by']} is too small for the December set ({stats['available']}, wanted {phishing + legitimate} rows)")

    processed_dir.mkdir(parents=True, exist_ok=True)
    path = processed_dir / FILENAME
    trial = path.with_suffix(".partial")
    frame.to_csv(trial, index=False, encoding="utf-8", lineterminator="\n")
    digest = sha256_file(trial)
    if config.HOLDOUT_DECEMBER_SHA256 and digest != config.HOLDOUT_DECEMBER_SHA256:
        trial.unlink()
        raise data.HashMismatchError(
            f"{FILENAME} would have SHA-256 {digest}, but the frozen set is {config.HOLDOUT_DECEMBER_SHA256}. "
            "It is evaluation data: it must not change after it was frozen."
        )
    trial.replace(path)
    stats.update(
        sha256=digest, crawl=config.HOLDOUT_DECEMBER_CRAWL_ID, phishing_list_commit=config.PHISHING_DATABASE_DECEMBER_COMMIT,
        excluded_domains_of_existing_tables_and_sets=len(used), excluded_domains_of_the_older_phishing_file=len(older_domains),
        phishing_rows_first_listed_after_october=int(new_since_october(frame, raw_dir).sum()),
    )
    reports_dir.mkdir(parents=True, exist_ok=True)
    (reports_dir / REPORT).write_text(json.dumps(stats, indent=2), encoding="utf-8", newline="\n")
    log(f"[data] December set of v1.4: {len(frame):,} rows, {int(frame['label'].sum()):,} of them phishing, "
        f"{stats['distinct_domains']:,} domains, SHA-256 {digest[:16]}...")
    return stats
