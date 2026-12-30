"""The fresh hold-out set of v1.1: URLs the model has never seen, in the mix of the validation split.

v1.0 used its test split once, so v1.1 cannot be judged on it again without optimism. This module
builds a new evaluation set from sources that play no part in training:

* phishing: links of the Phishing.Database snapshot;
* legitimate home pages and mixed pages: pages that Common Crawl fetched successfully, taken from
  index blocks chosen at random (the bundled snapshot);
* legitimate news articles: two GDELT days of 2026, three years after the training pool.

Rules: no registered domain that occurs in the training or validation split (a platform that only
the v1.0 test split contains may appear: the model never learned from it, exactly like the unseen
platforms inside validation); a registered domain never carries both labels; at most a few phishing
URLs per site, where every customer subdomain of a hosting platform is a site of its own; duplicates
are judged on the normalised URL; the class ratio, the share of bare URLs in each class and the share
of news among legitimate deep URLs are copied from the validation split, so a difference in score
reflects new data rather than a different mix. Everything is seeded.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterable
from dataclasses import asdict, dataclass
from pathlib import Path

import numpy as np
import pandas as pd

from phishguard import config, data, features
from phishguard.features import host_registered_domain, is_ip_host, normalise_url, parse_url, strip_www, validate_url
from phishguard.integrity import sha256_file

HOLDOUT_FILENAME = "holdout.csv"
#: The fresh hold-out of v1.2. The file above was scored in v1.1 and is validation data since.
HOLDOUT_V12_FILENAME = "holdout_v12.csv"
#: The fresh hold-out of v1.3. The file above was scored in v1.2 and is validation data since.
HOLDOUT_V13_FILENAME = "holdout_v13.csv"
STRATA = ("phishing_bare", "phishing_deep", "legitimate_bare", "legitimate_news", "legitimate_mixed")


@dataclass(frozen=True)
class Mix:
    """Proportions that the hold-out copies from a reference split."""

    phishing: float  # share of phishing rows
    phishing_bare: float  # share of bare URLs (nothing after the host) among phishing rows
    legitimate_bare: float  # share of bare URLs among legitimate rows
    legitimate_deep_news: float  # share of news articles among legitimate deep URLs


def mix_of(reference: pd.DataFrame) -> Mix:
    """Measure the mix of a split (columns ``url``, ``label``, ``source``)."""
    deep = reference["url"].map(lambda url: data._is_deep(parse_url(url))).to_numpy()
    phishing = (reference["label"] == 1).to_numpy()
    news = (reference["source"] == "gdelt").to_numpy()
    legitimate_deep = ~phishing & deep
    return Mix(
        phishing=float(phishing.mean()),
        phishing_bare=float((~deep)[phishing].mean()),
        legitimate_bare=float((~deep)[~phishing].mean()),
        legitimate_deep_news=float(news[legitimate_deep].mean()),
    )


def _targets(n_rows: int, mix: Mix) -> dict[str, int]:
    """Rows wanted per stratum for a set of ``n_rows`` rows (ordinary rounding, parts add up)."""
    phishing = int(n_rows * mix.phishing + 0.5)
    phishing_bare = int(phishing * mix.phishing_bare + 0.5)
    legitimate = n_rows - phishing
    legitimate_bare = int(legitimate * mix.legitimate_bare + 0.5)
    legitimate_deep = legitimate - legitimate_bare
    news = int(legitimate_deep * mix.legitimate_deep_news + 0.5)
    return {
        "phishing_bare": phishing_bare,
        "phishing_deep": phishing - phishing_bare,
        "legitimate_bare": legitimate_bare,
        "legitimate_news": news,
        "legitimate_mixed": legitimate_deep - news,
    }


def site_of(host: str) -> str:
    """The site a host belongs to, counting private suffixes of the public suffix list.

    On a hosting platform every customer has a site of their own: ``user1.github.io`` and
    ``user2.github.io`` are two sites, although both have the registered domain ``github.io``.
    Elsewhere the site is the registered domain.
    """
    if not host or is_ip_host(host):
        return host
    result = features._EXTRACT(host, include_psl_private_domains=True)
    return f"{result.domain}.{result.suffix}" if result.suffix and result.domain else host


def _candidates(urls: Iterable[str]) -> pd.DataFrame:
    """Valid, de-duplicated URLs with registered domain, site and whether they are deep, sorted."""
    rows: list[tuple[str, str, str, bool]] = []
    seen: set[str] = set()
    for text in sorted(set(urls)):
        check = validate_url(text)
        if not check.ok:
            continue
        key = normalise_url(check.url)
        if key in seen:
            continue
        seen.add(key)
        parsed = parse_url(check.url)
        rows.append((check.url, host_registered_domain(parsed.host), site_of(parsed.host), data._is_deep(parsed)))
    # an empty table must keep a boolean column, or a selection by it would drop the columns (v1.4: no phishing)
    return pd.DataFrame(rows, columns=["url", "domain", "site", "deep"]).astype({"deep": bool})


def _shuffled(frame: pd.DataFrame, seed: int) -> pd.DataFrame:
    """Seeded shuffle of a frame that is already in a canonical order."""
    return frame.iloc[np.random.default_rng(seed).permutation(len(frame))]


def _capped(frame: pd.DataFrame, limit: int, column: str = "domain") -> pd.DataFrame:
    return frame[frame.groupby(column, sort=False).cumcount() < limit]


def _main_home_pages(roots: pd.DataFrame) -> pd.DataFrame:
    """One home page per registered domain: the one on the main host (``www.`` or none) if present."""
    rows: list[tuple[str, str]] = []
    for domain, group in roots.groupby("domain", sort=True):
        urls = sorted(group["url"])
        main = next((url for url in urls if strip_www(parse_url(url).host) == domain), urls[0])
        rows.append((main, str(domain)))
    return pd.DataFrame(rows, columns=["url", "domain"])


def build_holdout(
    *,
    phishing_urls: Iterable[str],
    crawl_pages: pd.DataFrame,
    news_urls: Iterable[str],
    known_domains: set[str],
    mix: Mix,
    n_rows: int,
    seed: int = config.SEED,
) -> tuple[pd.DataFrame, dict]:
    """Assemble the hold-out (columns ``url``, ``label``, ``source``, ``domain``) and its statistics.

    ``crawl_pages`` has the columns ``url``, ``kind`` (``root`` or ``deep``) and ``domain_pages``.
    When a pool cannot fill its stratum, the whole set shrinks so that the mix is kept.
    """
    phishing_all = _candidates(phishing_urls)
    phishing_domains = set(phishing_all["domain"])
    excluded = known_domains | phishing_domains
    phishing = _capped(
        _shuffled(phishing_all[~phishing_all["domain"].isin(known_domains)], seed),
        config.HOLDOUT_PHISHING_PER_SITE,
        "site",
    )

    crawl = crawl_pages[crawl_pages["domain_pages"] >= config.HOLDOUT_MIN_SITE_PAGES]
    roots = _candidates(crawl.loc[crawl["kind"] == "root", "url"])
    roots = roots[~roots["deep"] & ~roots["domain"].isin(excluded)]
    homes = _shuffled(_main_home_pages(roots), seed + 1)

    news = _candidates(news_urls)
    news = _capped(_shuffled(news[news["deep"] & ~news["domain"].isin(excluded)], seed + 2), config.HOLDOUT_NEWS_PER_DOMAIN)

    mixed_all = _candidates(crawl.loc[crawl["kind"] == "deep", "url"])
    mixed_all = mixed_all[mixed_all["deep"] & ~mixed_all["domain"].isin(excluded)]

    def pools(n_homes: int) -> dict[str, pd.DataFrame]:
        chosen_homes = homes.head(n_homes)
        mixed = _capped(_shuffled(mixed_all[~mixed_all["domain"].isin(set(chosen_homes["domain"]))], seed + 3), 1)
        return {
            "phishing_bare": phishing[~phishing["deep"]],
            "phishing_deep": phishing[phishing["deep"]],
            "legitimate_bare": chosen_homes,
            "legitimate_news": news,
            "legitimate_mixed": mixed,
        }

    targets = _targets(n_rows, mix)
    available = {name: len(pool) for name, pool in pools(len(homes)).items()}
    ratios = {name: available[name] / targets[name] for name in STRATA if targets[name] > 0}
    limited_by = min(ratios, key=ratios.get) if ratios else None
    scale = min(1.0, min(ratios.values())) if ratios else 1.0
    rows = n_rows if scale >= 1.0 else int(n_rows * scale)
    while rows > 0:
        targets = _targets(rows, mix)
        chosen = pools(targets["legitimate_bare"])
        if all(len(chosen[name]) >= targets[name] for name in STRATA):
            break
        rows -= 1
    else:
        raise ValueError("the pools are too small to build any hold-out set")

    sources = {
        "phishing_bare": "phishing_database", "phishing_deep": "phishing_database",
        "legitimate_bare": "commoncrawl", "legitimate_news": "gdelt_2026", "legitimate_mixed": "commoncrawl",
    }
    parts = [
        pd.DataFrame(
            {
                "url": chosen[name]["url"].head(targets[name]).to_numpy(),
                "label": np.int8(1 if name.startswith("phishing") else 0),
                "source": sources[name],
            }
        )
        for name in STRATA
    ]
    combined, cleaning = data.clean(pd.concat(parts, ignore_index=True))
    if cleaning["rows_out"] != cleaning["rows_in"]:
        raise ValueError(f"hold-out candidates were not clean: {cleaning}")
    combined["domain"] = [host_registered_domain(parse_url(url).host) for url in combined["url"]]
    combined = combined.sort_values(["label", "source", "url"], kind="stable").reset_index(drop=True)
    stats = {
        "seed": seed,
        "requested_rows": n_rows,
        "rows": int(len(combined)),
        "scale": 1.0 if rows == n_rows else rows / n_rows,
        "limited_by": limited_by if rows != n_rows else None,
        "mix": asdict(mix),
        "targets": targets,
        "available": available,
        "phishing_pool_rows": int(len(phishing_all)),
        "phishing_pool_domains": int(len(phishing_domains)),
        "phishing_rows_on_new_domains": int((~phishing_all["domain"].isin(known_domains)).sum()),
        "distinct_domains": int(combined["domain"].nunique()),
    }
    return combined[["url", "label", "source", "domain"]], stats


# --------------------------------------------------------------------------------------------------
# The real hold-out: bundled crawl snapshot + pinned downloads -> data/processed/holdout.csv
# --------------------------------------------------------------------------------------------------


def load_bundled(name: str, bundled_dir: Path | None = None) -> pd.DataFrame:
    """Read one bundled snapshot file (of v1.1 to v1.4) after checking it against its pinned SHA-256."""
    path = (bundled_dir or config.BUNDLED_DIR) / name
    expected = {**config.BUNDLED_FILES, **config.BUNDLED_FILES_V12, **config.BUNDLED_FILES_V13, **config.BUNDLED_FILES_V14, **config.BUNDLED_FILES_V15, **config.BUNDLED_FILES_V16, **config.BUNDLED_FILES_V17}[name]
    actual = sha256_file(path)
    if actual != expected:
        raise data.HashMismatchError(f"{name}: bundled file has SHA-256 {actual}, expected {expected}")
    return pd.read_csv(path, dtype=str, keep_default_na=False, na_filter=False, encoding="utf-8")


def load_holdout(processed_dir: Path = config.PROCESSED_DIR, filename: str = HOLDOUT_FILENAME) -> pd.DataFrame:
    """Load a saved hold-out set (same columns as a split): by default the one of v1.1."""
    frame = pd.read_csv(
        processed_dir / filename,
        dtype={"url": str, "source": str, "domain": str},
        keep_default_na=False,
        na_filter=False,
        encoding="utf-8",
    )
    frame["label"] = frame["label"].astype("int8")
    return frame


def prepare_holdout(
    raw_dir: Path = config.RAW_DIR,
    processed_dir: Path = config.PROCESSED_DIR,
    reports_dir: Path = config.REPORTS_DIR,
    bundled_dir: Path | None = None,
    log: Callable[[str], None] = print,
) -> dict:
    """Build and save the hold-out from the verified raw files, the bundle and the saved splits."""
    by_kind: dict[str, list[Path]] = {}
    for source in data.SOURCES:
        by_kind.setdefault(source.kind, []).append(raw_dir / source.filename)
    with open(by_kind["phishing_links"][0], encoding="utf-8", errors="replace") as handle:
        phishing_urls = [line.strip() for line in handle if line.strip()]
    news_urls: list[str] = []
    for path in by_kind["gdelt_holdout"]:
        news_urls.extend(data.load_gdelt_urls(path))
    crawl_pages = load_bundled(config.BUNDLED_RANDOM_PAGES, bundled_dir)
    crawl_pages["domain_pages"] = crawl_pages["domain_pages"].astype(int)

    splits = {name: data.load_split(name, processed_dir) for name in ("train", "validation")}
    known_domains = set(splits["train"]["domain"]) | set(splits["validation"]["domain"])
    frame, stats = build_holdout(
        phishing_urls=phishing_urls,
        crawl_pages=crawl_pages,
        news_urls=news_urls,
        known_domains=known_domains,
        mix=mix_of(splits["validation"]),
        n_rows=config.HOLDOUT_ROWS,
        seed=config.SEED,
    )
    path = processed_dir / HOLDOUT_FILENAME
    frame.to_csv(path, index=False, encoding="utf-8", lineterminator="\n")
    stats["sha256"] = sha256_file(path)
    if config.HOLDOUT_SHA256 and stats["sha256"] != config.HOLDOUT_SHA256:
        raise data.HashMismatchError(
            f"{HOLDOUT_FILENAME} has SHA-256 {stats['sha256']}, but the frozen set is {config.HOLDOUT_SHA256}. "
            "The hold-out is evaluation data: it must not change after it was frozen."
        )
    reports_dir.mkdir(parents=True, exist_ok=True)
    (reports_dir / "holdout.json").write_text(json.dumps(stats, indent=2), encoding="utf-8", newline="\n")
    log(
        f"[data] hold-out: {len(frame):,} rows, {100 * frame['label'].mean():.2f}% phishing, "
        f"{stats['distinct_domains']:,} domains, SHA-256 {stats['sha256'][:16]}..."
    )
    return stats


# --------------------------------------------------------------------------------------------------
# The fresh hold-out of v1.2: the same rules, other sources -> data/processed/holdout_v12.csv
# --------------------------------------------------------------------------------------------------


def read_lines(path: Path) -> list[str]:
    """The non-empty lines of a text file of URLs, stripped."""
    with open(path, encoding="utf-8", errors="replace") as handle:
        return [line.strip() for line in handle if line.strip()]


def registered_domains_of(urls: Iterable[str]) -> set[str]:
    """The registered domains of every analysable URL of a list (lines that are no URL are skipped)."""
    domains: set[str] = set()
    for text in urls:
        check = validate_url(text)
        if check.ok:
            domains.add(host_registered_domain(parse_url(check.url).host))
    return domains


def prepare_holdout_v12(
    raw_dir: Path = config.RAW_DIR,
    processed_dir: Path = config.PROCESSED_DIR,
    reports_dir: Path = config.REPORTS_DIR,
    bundled_dir: Path | None = None,
    log: Callable[[str], None] = print,
) -> dict:
    """Build and save the fresh hold-out of v1.2 (``holdout_v12.csv``).

    The rules are those of :func:`build_holdout`. What differs from v1.1 is where the material comes
    from, so that it is independent of everything v1.2 learns from or is tuned on:

    * phishing: the newer link file of Phishing.Database, and of that only registered domains that
      the older file (the phishing source of v1.1 and of the v1.2 training additions) does not list;
    * legitimate home pages and mixed pages: random index blocks of the October crawl (training
      additions come from November);
    * legitimate news: two GDELT days of 2026 that nothing else uses.

    No registered domain of the training split, of the training additions of v1.1, of the validation
    split or of the v1.1 hold-out (which is validation data in v1.2) can occur. Those files are read,
    never written; the additions must exist already, because they are training data too.
    """
    if not (processed_dir / "train_additions.csv").is_file():
        raise FileNotFoundError(
            "train_additions.csv is missing: the training additions of v1.1 are built before the hold-out of v1.2, "
            "which has to avoid their registered domains (run `phishguard data`)"
        )
    by_kind: dict[str, list[Path]] = {}
    for source in data.SOURCES:
        by_kind.setdefault(source.kind, []).append(raw_dir / source.filename)
    older_domains = registered_domains_of(read_lines(by_kind["phishing_links"][0]))
    phishing_urls = read_lines(by_kind["phishing_links_newer"][0])
    news_urls: list[str] = []
    for path in by_kind["gdelt_holdout_v12"]:
        news_urls.extend(data.load_gdelt_urls(path))
    crawl_pages = load_bundled(config.BUNDLED_RANDOM_PAGES_OCTOBER, bundled_dir)
    crawl_pages["domain_pages"] = crawl_pages["domain_pages"].astype(int)

    splits = {name: data.load_split(name, processed_dir) for name in ("train", "validation")}
    used = set(splits["train"]["domain"]) | set(splits["validation"]["domain"]) | set(load_holdout(processed_dir)["domain"])
    used |= set(data.load_table("train_additions", processed_dir)["domain"])
    frame, stats = build_holdout(
        phishing_urls=phishing_urls,
        crawl_pages=crawl_pages,
        news_urls=news_urls,
        known_domains=used | older_domains,
        mix=mix_of(splits["validation"]),
        n_rows=config.HOLDOUT_V12_ROWS,
        seed=config.SEED,
    )
    path = processed_dir / HOLDOUT_V12_FILENAME
    frame.to_csv(path, index=False, encoding="utf-8", lineterminator="\n")
    stats["sha256"] = sha256_file(path)
    if config.HOLDOUT_V12_SHA256 and stats["sha256"] != config.HOLDOUT_V12_SHA256:
        raise data.HashMismatchError(
            f"{HOLDOUT_V12_FILENAME} has SHA-256 {stats['sha256']}, but the frozen set is {config.HOLDOUT_V12_SHA256}. "
            "The hold-out is evaluation data: it must not change after it was frozen."
        )
    stats["excluded_domains_of_training_validation_and_the_v11_hold_out"] = len(used)
    stats["excluded_domains_of_the_older_phishing_file"] = len(older_domains)
    reports_dir.mkdir(parents=True, exist_ok=True)
    (reports_dir / "holdout_v12.json").write_text(json.dumps(stats, indent=2), encoding="utf-8", newline="\n")
    log(
        f"[data] hold-out of v1.2: {len(frame):,} rows, {100 * frame['label'].mean():.2f}% phishing, "
        f"{stats['distinct_domains']:,} domains, SHA-256 {stats['sha256'][:16]}..."
    )
    return stats


# --------------------------------------------------------------------------------------------------
# The fresh hold-out of v1.3: the same rules once more -> data/processed/holdout_v13.csv
# --------------------------------------------------------------------------------------------------

#: Tables whose registered domains the hold-out of v1.3 must avoid, besides the three splits: both
#: sets of training additions and both earlier hold-outs (validation data in v1.3).
_EARLIER_TABLES = ("train_additions", "train_additions_v12", "holdout", "holdout_v12")


def prepare_holdout_v13(
    raw_dir: Path = config.RAW_DIR,
    processed_dir: Path = config.PROCESSED_DIR,
    reports_dir: Path = config.REPORTS_DIR,
    bundled_dir: Path | None = None,
    log: Callable[[str], None] = print,
) -> dict:
    """Build and save the fresh hold-out of v1.3 (``holdout_v13.csv``).

    The rules are those of :func:`build_holdout`. The material is what nothing else has used:

    * phishing: the newer link file of Phishing.Database, and of that only registered domains that
      the older file does not list and that the hold-out of v1.2 did not take. The same list as the
      phishing of that hold-out, other domains; no training row comes from it;
    * legitimate home pages and mixed pages: random index blocks of the September crawl (training
      additions come from November, the hold-out of v1.2 from October);
    * legitimate news: GDELT days of 2026 that nothing else uses.

    No registered domain of any existing table can occur: the three splits (the test split
    included), both sets of training additions, both earlier hold-outs, and the targeted sets and
    challenge set of v1.1 and v1.2. Those files are read, never written, and must exist already.
    """
    from phishguard import additions

    for name in _EARLIER_TABLES:
        if not (processed_dir / f"{name}.csv").is_file():
            raise FileNotFoundError(
                f"{name}.csv is missing: the hold-out of v1.3 is built after every other table, because it has to "
                "avoid their registered domains (run `phishguard data`)"
            )
    by_kind: dict[str, list[Path]] = {}
    for source in data.SOURCES:
        by_kind.setdefault(source.kind, []).append(raw_dir / source.filename)
    older_domains = registered_domains_of(read_lines(by_kind["phishing_links"][0]))
    phishing_urls = read_lines(by_kind["phishing_links_newer"][0])
    news_urls: list[str] = []
    for path in by_kind["gdelt_holdout_v13"]:
        news_urls.extend(data.load_gdelt_urls(path))
    crawl_pages = load_bundled(config.BUNDLED_RANDOM_PAGES_SEPTEMBER, bundled_dir)
    crawl_pages["domain_pages"] = crawl_pages["domain_pages"].astype(int)

    splits = {name: data.load_split(name, processed_dir) for name in config.SPLIT_NAMES}
    used: set[str] = set()
    for frame in splits.values():
        used |= set(frame["domain"])
    for name in _EARLIER_TABLES:
        used |= set(data.load_table(name, processed_dir)["domain"])
    used |= additions._targeted_domains([*config.TARGETED_SETS.values(), *config.TARGETED_SETS_V12.values(), config.CHALLENGE_PATH])
    frame, stats = build_holdout(
        phishing_urls=phishing_urls,
        crawl_pages=crawl_pages,
        news_urls=news_urls,
        known_domains=used | older_domains,
        mix=mix_of(splits["validation"]),
        n_rows=config.HOLDOUT_V13_ROWS,
        seed=config.SEED,
    )
    path = processed_dir / HOLDOUT_V13_FILENAME
    frame.to_csv(path, index=False, encoding="utf-8", lineterminator="\n")
    stats["sha256"] = sha256_file(path)
    if config.HOLDOUT_V13_SHA256 and stats["sha256"] != config.HOLDOUT_V13_SHA256:
        raise data.HashMismatchError(
            f"{HOLDOUT_V13_FILENAME} has SHA-256 {stats['sha256']}, but the frozen set is {config.HOLDOUT_V13_SHA256}. "
            "The hold-out is evaluation data: it must not change after it was frozen."
        )
    stats["excluded_domains_of_existing_tables_and_sets"] = len(used)
    stats["excluded_domains_of_the_older_phishing_file"] = len(older_domains)
    reports_dir.mkdir(parents=True, exist_ok=True)
    (reports_dir / "holdout_v13.json").write_text(json.dumps(stats, indent=2), encoding="utf-8", newline="\n")
    log(
        f"[data] hold-out of v1.3: {len(frame):,} rows, {100 * frame['label'].mean():.2f}% phishing, "
        f"{stats['distinct_domains']:,} domains, SHA-256 {stats['sha256'][:16]}..."
    )
    return stats
