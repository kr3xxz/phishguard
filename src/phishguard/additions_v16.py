"""Training additions that were built for v1.6 (``docs/BRIEF_V1_6.md``, section 4) and dropped: no released model is fitted
on them. In one table, all under ``config.DISTRUSTED_ENDINGS``.

Why they were dropped (decision D-139): 45% of the ordinary sites came with a path and none of the phishing domains did,
so the model learned that under these endings a path means a harmless page. Repaired versions of the table were no
better than none. ``scripts/compare_additions_v16.py`` builds the table and repeats the trials
(``reports/v16_additions.md``). The scorecard takes :func:`shares_of_endings` from here.

* Ordinary sites: the training part of the sites that two crawls have seen, with the address that the October crawl has.
* Ordinary sites named in other alphabets, a few for an ending, from the November file that v1.2 set aside for training.
* Phishing domains of the list ``phishing-domains-ACTIVE.txt`` of Phishing.Database (the commit that supplies the
  links), one bare host for a registered domain, on no other list and not of a widely used site.

:func:`amounts` says how many of each an ending gets. The amounts were chosen on development data: with ordinary sites
alone the model also forgets which endings phishing uses, with many listed domains it comes to distrust common endings.

A domain is left out when any table, fixed set, evaluation set or other list has it. Whatever the list of CERT Polska
names, of any month, never gets in: it is the independent judge.
"""

from __future__ import annotations

import json
import math
from collections import Counter
from collections.abc import Callable
from pathlib import Path

import pandas as pd

from phishguard import config, data, holdout, holdout_v15, holdout_v16
from phishguard.features import host_registered_domain, parse_url, read_host
from phishguard.integrity import sha256_file

STEM = "train_additions_v16"
REPORT = "train_additions_v16.json"
SEED = config.SEED + 41
#: Random index blocks that earlier versions read. Used here for one thing only: how common an ending is among sites.
CRAWLED_PAGES = (config.BUNDLED_RANDOM_PAGES, config.BUNDLED_RANDOM_PAGES_OCTOBER, config.BUNDLED_RANDOM_PAGES_V12, config.BUNDLED_RANDOM_PAGES_SEPTEMBER,
                 config.BUNDLED_RANDOM_PAGES_V13, config.BUNDLED_RANDOM_PAGES_AUGUST, config.BUNDLED_RANDOM_PAGES_DECEMBER, config.BUNDLED_RANDOM_PAGES_V15)


def _ending(host: str) -> str:
    """The ending of a host as the model reads it: ``com.cn`` is one of its own, not ``cn``."""
    return read_host(host)[2]


def _with_enough_pages(name: str, bundled_dir: Path | None) -> pd.DataFrame:
    """The pages of a crawl snapshot that belong to sites with enough pages in it; ``name`` is the registered domain."""
    pages = holdout.load_bundled(name, bundled_dir)
    pages = pages[pages["domain_pages"].astype(int) >= config.HOLDOUT_MIN_SITE_PAGES]
    return pages.assign(name=[host_registered_domain(parse_url(url).host) for url in pages["url"]])


def shares_of_endings(bundled_dir: Path | None = None) -> dict[str, float]:
    """The share of every ending among the sites of randomly drawn index blocks."""
    names = {name for file in CRAWLED_PAGES for name in _with_enough_pages(file, bundled_dir)["name"]}
    return {ending: number / len(names) for ending, number in sorted(Counter(map(_ending, names)).items())}


def amounts(ending: str, *, ordinary: int, phishing: int, called_for: float, sites: int, listed: int) -> tuple[int, int]:
    """How many ordinary sites and how many listed domains an ending gets.

    ``ordinary`` and ``phishing`` are its domains in the training data of v1.5, ``called_for`` the ordinary ones that its
    share among crawled sites would give it, ``sites`` and ``listed`` what there is to take. The listed domains never
    raise the number of phishing domains for an ordinary one above what it was in v1.5.
    """
    more = min(sites, max(config.ADDITIONS_V16_SITES_AT_LEAST, math.ceil(called_for) - ordinary))
    if ending in config.ADDITIONS_V16_NOT_LISTED:
        return more, 0
    return more, min(listed, config.ADDITIONS_V16_LISTED_AT_MOST, phishing * more // max(ordinary, 1))


def _sites_in_other_alphabets(taken: set[str], bundled_dir: Path | None) -> pd.DataFrame:
    """One page of every usable site, the home page when the index block has it, in a seeded order."""
    pages = _with_enough_pages(config.BUNDLED_IDN_PAGES, bundled_dir)
    pages = pages[~pages["name"].isin(taken)].assign(home=lambda rows: rows["kind"] == "root")
    pages = pages.sort_values(["home", "url"], ascending=[False, True], kind="stable").drop_duplicates("name").sort_values("name")
    return pages.assign(ending=pages["name"].map(_ending)).sample(frac=1, random_state=SEED + 2)


def _listed_domains(entries: pd.DataFrame, unusable: set[str]) -> pd.DataFrame:
    """``host``, ``domain`` and ``ending`` of every usable entry under a distrusted ending, in a seeded order."""
    hosts = [host for host in entries["host"]
             if host.isascii() and "xn--" not in host and _ending(host) in config.DISTRUSTED_ENDINGS and holdout_v16.is_free(host, unusable)]
    pool = holdout_v15._one_host_per_domain(hosts, SEED + 1)
    return pool.assign(ending=pool["host"].map(_ending))


def prepare_additions_v16(
    raw_dir: Path = config.RAW_DIR,
    processed_dir: Path = config.PROCESSED_DIR,
    reports_dir: Path = config.REPORTS_DIR,
    bundled_dir: Path | None = None,
    log: Callable[[str], None] = print,
) -> dict:
    """Build the table; one that differs from the pinned SHA-256 is refused before the file changes."""
    raw_dir, processed_dir, reports_dir = Path(raw_dir), Path(processed_dir), Path(reports_dir)
    for name in holdout_v16.FILENAMES:
        if not (processed_dir / name).is_file():
            raise FileNotFoundError(f"{name} is missing: the additions of v1.6 are built after the evaluation sets, because they have to avoid their domains")
    taken = holdout_v16.known_domains(processed_dir) | set(holdout_v15.load_cert_polska(bundled_dir)["domain"])
    for name in (holdout_v16.FILENAME, holdout_v16.SITES_FILENAME):
        taken |= set(pd.read_csv(processed_dir / name)["domain"])
    entries, other_lists = holdout_v16.domains_list(raw_dir), holdout_v16.other_lists_without_domains(raw_dir)
    lists = other_lists | set(entries["domain"])

    sites = holdout_v16.load_sites(bundled_dir)
    sites = sites[(sites["part"] == "training") & ~sites["name"].isin(taken | lists)].sample(frac=1, random_state=SEED)
    foreign = _sites_in_other_alphabets(taken | lists, bundled_dir)

    ranks = data.load_tranco(raw_dir / next(source.filename for source in data.SOURCES if source.kind == "tranco"))
    # A listed domain that two crawls eight weeks apart have seen may be an ordinary site that was broken into: it is
    # trained on as neither.
    crawled = {name for file in (config.BUNDLED_DISTRUSTED_V16, config.BUNDLED_DISTRUSTED_MORE_V16) for name in holdout.load_bundled(file, bundled_dir)["name"]}
    pool = _listed_domains(entries, taken | other_lists | crawled | set(ranks))

    before = pd.concat([data.load_table(name, processed_dir)[["domain", "label"]] for name in ("train", *data.TRAINING_ADDITIONS_V15)]).drop_duplicates("domain")
    counts = Counter(zip(before["domain"].map(_ending), before["label"], strict=True))
    shares, all_ordinary = shares_of_endings(bundled_dir), int((before["label"] == 0).sum())
    chosen, picked, others, by_ending = [], [], [], {}
    for ending in sorted(config.DISTRUSTED_ENDINGS):
        here, listed = sites[sites["ending"] == ending], pool[pool["ending"] == ending]
        ordinary, phishing = counts[ending, 0], counts[ending, 1]
        more, bad = amounts(ending, ordinary=ordinary, phishing=phishing, called_for=shares.get(ending, 0.0) * all_ordinary, sites=len(here), listed=len(listed))
        chosen.append(here.head(more))
        picked.append(listed.head(bad))
        others.append(foreign[foreign["ending"] == ending].head(config.ADDITIONS_V16_OTHER_ALPHABETS))
        by_ending[ending] = {"ordinary before": ordinary, "phishing before": phishing, "sites": more, "in other alphabets": len(others[-1]), "listed": bad}
    chosen, picked, others = pd.concat(chosen), pd.concat(picked), pd.concat(others)
    frame = pd.concat([
        pd.DataFrame({"url": chosen["october_url"], "label": 0, "source": "crawl_endings", "domain": chosen["name"]}),
        pd.DataFrame({"url": others["url"], "label": 0, "source": "crawl_idn", "domain": others["name"]}),
        pd.DataFrame({"url": [f"https://{host}/" for host in picked["host"]], "label": 1, "source": "phishing_domains", "domain": picked["domain"]}),
    ], ignore_index=True).drop_duplicates("domain").sort_values(["label", "url"], kind="stable").reset_index(drop=True)

    path = processed_dir / f"{STEM}.csv"
    trial = path.with_suffix(".partial")
    frame.to_csv(trial, index=False, encoding="utf-8", lineterminator="\n")
    digest = sha256_file(trial)
    if config.ADDITIONS_V16_SHA256 and digest != config.ADDITIONS_V16_SHA256:
        trial.unlink()
        raise data.HashMismatchError(f"{path.name} would have SHA-256 {digest}, but the pinned table is {config.ADDITIONS_V16_SHA256}")
    trial.replace(path)
    numbers = frame["source"].value_counts()
    report = {
        "rows": len(frame), "sha256": digest, "seed": SEED, "sites": int(numbers.get("crawl_endings", 0)), "sites_available": len(sites),
        "endings": sum(1 for row in by_ending.values() if row["sites"]), "in_other_alphabets": int(numbers.get("crawl_idn", 0)), "in_other_alphabets_available": int(foreign["ending"].isin(config.DISTRUSTED_ENDINGS).sum()),
        "phishing_domains": int(numbers.get("phishing_domains", 0)), "phishing_domains_available": len(pool), "by_ending": by_ending,
    }
    reports_dir.mkdir(parents=True, exist_ok=True)
    (reports_dir / REPORT).write_text(json.dumps(report, indent=2), encoding="utf-8", newline="\n")
    log(f"[data] {path.name}: {report['sites']:,} ordinary sites under {report['endings']} distrusted endings, {report['in_other_alphabets']} named in other alphabets and "
        f"{report['phishing_domains']:,} phishing domains, SHA-256 {digest[:16]}...")
    return report


def load(processed_dir: Path = config.PROCESSED_DIR) -> pd.DataFrame:
    """The table as it was built."""
    return holdout.load_holdout(processed_dir, f"{STEM}.csv")
