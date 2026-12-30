"""False alarms per crawl month (v1.4), and the August table that guards the thresholds since v1.4.

Common Crawl publishes one crawl a month. The training additions of every model come from November;
the hold-outs come from November, October, September and December. A rate that is measured on the
month of the training data can be too good for any other month, so v1.4 reports each month on its
own (target 4 of ``docs/BRIEF_V1_4.md``) and sets its limits on months that no training row is from.

The pages of a month are read in index blocks, and the pages of one block are neighbours in the
alphabet of host names: often one country ending, sometimes one hoster. False alarms come in such
groups. An interval that treats every page as a draw of its own (Wilson) is then too narrow, so the
intervals here draw whole blocks.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterable
from pathlib import Path

import numpy as np
import pandas as pd

from phishguard import config, data, holdout, holdout_v14
from phishguard.integrity import sha256_file

RESAMPLES = 4_000
SEED = config.SEED + 17
AUGUST_FILENAME = "longtail_august.csv"
AUGUST_REPORT = "longtail_august.json"
#: Every table that exists before the August table, besides the splits; it shares no domain with any.
TABLES_BEFORE_AUGUST = ("train_additions", "train_additions_v12", "holdout", "holdout_v12", "holdout_v13", "holdout_v14", "holdout_v14_december")


def _drawn_rates(flagged, blocks, resamples: int, seed: int) -> np.ndarray:
    """The share of flagged rows in ``resamples`` sets of as many blocks as there are, drawn with replacement."""
    _, index = np.unique(np.asarray(blocks), return_inverse=True)
    rows = np.bincount(index).astype(float)
    hits = np.bincount(index, weights=np.asarray(flagged, dtype=float))
    draws = np.random.default_rng(seed).multinomial(len(rows), np.full(len(rows), 1 / len(rows)), size=resamples)
    return (draws @ hits) / (draws @ rows)


def block_interval(flagged, blocks, *, resamples: int = RESAMPLES, seed: int = SEED) -> tuple[float, float]:
    """95% interval of a rate whose rows were read in blocks."""
    low, high = np.quantile(_drawn_rates(flagged, blocks, resamples, seed), [0.025, 0.975])
    return float(low), float(high)


def block_difference(first, second, *, resamples: int = RESAMPLES, seed: int = SEED) -> tuple[float, float, float]:
    """Difference of two rates (first minus second) with its 95% interval; each is ``(flagged, blocks)``."""
    drawn = _drawn_rates(*first, resamples, seed) - _drawn_rates(*second, resamples, seed + 1)
    low, high = np.quantile(drawn, [0.025, 0.975])
    return float(np.mean(first[0]) - np.mean(second[0])), float(low), float(high)


def blocks_of(urls: Iterable[str], pools: Iterable[pd.DataFrame]) -> np.ndarray:
    """The index block that each crawled page was read from (``pools``: bundled files with ``url`` and ``block``)."""
    where: dict[str, int] = {}
    for pool in pools:
        where.update(zip(pool["url"], pool["block"].astype(int), strict=True))
    return np.array([where[url] for url in urls])


def prepare_longtail_august(
    raw_dir: Path = config.RAW_DIR,
    processed_dir: Path = config.PROCESSED_DIR,
    reports_dir: Path = config.REPORTS_DIR,
    bundled_dir: Path | None = None,
    log: Callable[[str], None] = print,
) -> dict:
    """Build ``longtail_august.csv``: legitimate home pages and other pages of the August crawl, in the
    numbers of a hold-out, chosen by the rules of a hold-out. No released model has learned from August
    (v1.3 measured what its pages would do as training data and did not take them, D-085)."""
    raw_dir, processed_dir, reports_dir = Path(raw_dir), Path(processed_dir), Path(reports_dir)
    known = holdout_v14._set_domains()
    for name in config.SPLIT_NAMES:
        known |= set(data.load_split(name, processed_dir)["domain"])
    for name in TABLES_BEFORE_AUGUST:
        known |= set(data.load_table(name, processed_dir)["domain"])
    names = {source.kind: source.filename for source in data.SOURCES}
    for kind in ("phishing_links", "phishing_links_newer", "phishing_links_december"):
        known |= holdout.registered_domains_of(holdout.read_lines(raw_dir / names[kind]))
    pages = holdout.load_bundled(config.BUNDLED_RANDOM_PAGES_AUGUST, bundled_dir)
    pages["domain_pages"] = pages["domain_pages"].astype(int)
    rows = config.LONGTAIL_AUGUST_HOME_PAGES + config.LONGTAIL_AUGUST_OTHER_PAGES
    mix = holdout.Mix(phishing=0.0, phishing_bare=1.0, legitimate_bare=config.LONGTAIL_AUGUST_HOME_PAGES / rows, legitimate_deep_news=0.0)
    frame, stats = holdout.build_holdout(phishing_urls=[], crawl_pages=pages, news_urls=[], known_domains=known, mix=mix, n_rows=rows, seed=SEED)
    if stats["limited_by"]:
        raise ValueError(f"the August pool is too small: {stats['available']}")
    path = processed_dir / AUGUST_FILENAME
    trial = path.with_suffix(".partial")
    frame.to_csv(trial, index=False, encoding="utf-8", lineterminator="\n")
    digest = sha256_file(trial)
    if config.LONGTAIL_AUGUST_SHA256 and digest != config.LONGTAIL_AUGUST_SHA256:
        trial.unlink()
        raise data.HashMismatchError(f"{AUGUST_FILENAME} would have SHA-256 {digest}, but the frozen table is {config.LONGTAIL_AUGUST_SHA256}")
    trial.replace(path)
    stats.update(sha256=digest, crawl=config.TRAINING_V13_CRAWL_ID, excluded_domains=len(known))
    reports_dir.mkdir(parents=True, exist_ok=True)
    (reports_dir / AUGUST_REPORT).write_text(json.dumps(stats, indent=2), encoding="utf-8", newline="\n")
    log(f"[data] August table of v1.4: {len(frame):,} legitimate pages, SHA-256 {digest[:16]}...")
    return stats
