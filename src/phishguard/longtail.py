"""Training additions of v1.2: pages of small, unknown sites and recent phishing, in the mix of validation.

v1.0 and v1.1 learned "legitimate" from famous sites (PhiUSIIL), a few thousand mixed pages and news
articles. On home pages of ordinary crawled sites they flag four URLs in a hundred where their
threshold promises one (``docs/EVALUATION.md`` 11.4 and 14.1). This module selects what was missing:

* legitimate: home pages and other pages that Common Crawl fetched successfully in November 2026,
  from index blocks chosen at random (the bundled file ``..._random_pages_v12.csv.gz``; blocks that
  v1.1 had read, and their neighbours, are not among them);
* phishing: links of the older Phishing.Database file. Adding only legitimate rows would teach the
  model less than adding both classes (measured before the plan), and it would shift the class
  ratio and the share of bare URLs;
* legitimate home pages of sites with internationalised names, until the training data holds as
  many legitimate as phishing URLs on such sites, so that the kind of name says nothing by itself;
* legitimate home pages on other hosts of the chosen sites (``shop.example.de``), a few per site.
  The home-page rule takes one page per site and prefers the main host, so without them a host with
  a subdomain is rare among the legitimate rows and common among phishing (decision D-073).

Nothing is invented: every legitimate URL is an index line of a page that a public crawler fetched
with HTTP 200. Rules (:func:`select_additions`): new registered domains only; legitimate pages
never where a phishing file lists the domain or where anyone can publish; the home-page rule of the
hold-outs; a few phishing URLs per site; the class ratio and the share of bare URLs per class of the
validation split. The rows go to ``data/processed/train_additions_v12.csv``; ``train.csv`` and the
additions of v1.1 stay as they are.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterable
from pathlib import Path

import numpy as np
import pandas as pd

from phishguard import config, crawlindex, data, holdout, hosting, idn
from phishguard.features import host_registered_domain, parse_url, split_host, strip_www

ADDITIONS_V12_FILENAME = "train_additions_v12.csv"
SOURCE_PAGES, SOURCE_IDN, SOURCE_PHISHING = "longtail_crawl", "longtail_idn", "longtail_phishing"
SOURCE_SUBDOMAIN = "longtail_subdomain"
#: No public suffix may give more than this share of the internationalised top-up (rounded up).
IDN_MAX_SUFFIX_SHARE = 1 / 8


def _legitimate_pool(urls: Iterable[str], excluded: set[str], *, deep: bool) -> pd.DataFrame:
    """Candidates of one kind (home pages or deep pages) on domains that are free and that are not
    a place where anyone can publish."""
    frame = holdout._candidates(urls)
    frame = frame[(frame["deep"] == deep) & ~frame["domain"].isin(excluded)]
    # a boolean array, not a Series: an empty Series would be read as a list of column names
    keep = np.array([not hosting.is_user_content(parse_url(url).host) for url in frame["url"]], dtype=bool)
    return frame[keep]


def _sizes(n_home: int, mix: holdout.Mix) -> dict[str, int]:
    """Rows per stratum that belong to ``n_home`` legitimate home pages (ordinary rounding)."""
    n_deep = int(n_home * (1 - mix.legitimate_bare) / mix.legitimate_bare + 0.5)
    n_phishing = int((n_home + n_deep) * mix.phishing / (1 - mix.phishing) + 0.5)
    n_bare = int(n_phishing * mix.phishing_bare + 0.5)
    return {"legitimate_bare": n_home, "legitimate_deep": n_deep, "phishing_bare": n_bare, "phishing_deep": n_phishing - n_bare}


def look_alike_for_release_12(url: str) -> bool:
    """Whether release 1.2 read the host of ``url`` as a brand look-alike: its three brand features
    (a brand in the subdomain, in the domain, or one typing error away) as its code computed them
    without a list of widely used domains.

    The top-up of internationalised home pages was chosen with this reading in v1.2, and it has to
    stay this reading. Until v1.3 the function below asked the live features instead. v1.3 changed
    what ``brand_typo`` means (a label of Latin twins is a look-alike spelling now), one candidate
    of 2,478 dropped out of the pool, the seeded shuffle moved, and a rebuilt copy trained on 70
    other rows than the released model (decision D-096). The helpers used here are those of v1.1
    and unchanged since; the table is pinned as well (``config.ADDITIONS_V12_SHA256``).
    """
    from phishguard import features

    host = strip_www(features._reading(parse_url(features.refang(url.strip()))).host)
    if not host or features.is_ip_host(host):
        return False
    subdomain, domain, _ = split_host(host)
    in_subdomain = bool(subdomain) and bool(features._is_impostor(features._host_brand_hits(subdomain), domain))
    in_domain = bool(features._is_impostor(features._host_brand_hits(domain), domain))
    typing_error = (bool(subdomain) and features._has_typosquat(subdomain)) or features._has_typosquat(domain)
    return bool(in_subdomain or in_domain or typing_error)


def _idn_candidates(pages: pd.DataFrame, excluded: set[str], min_pages: int) -> pd.DataFrame:
    """Home pages of sites with an internationalised name that may be added as legitimate.

    The site itself (``www.`` or no subdomain), enough crawled pages, a free domain, no user
    content, and no look-alike: neither a label in two alphabets nor a name that reads as a brand
    (as release 1.2 read it, :func:`look_alike_for_release_12`). Those are what the model is meant
    to flag.
    """
    rows = pages[(pages["kind"] == "root") & (pages["domain_pages"] >= min_pages)]
    frame = holdout._candidates(rows["url"])
    frame = frame[~frame["deep"] & ~frame["domain"].isin(excluded)]
    keep = []
    for url, domain in zip(frame["url"], frame["domain"], strict=True):
        host = parse_url(url).host
        keep.append(
            crawlindex.is_idn_site(host)
            and strip_www(host) == domain
            and not hosting.is_user_content(host)
            and idn.site_script(host) not in ("mixed", "other", "plain")
            and not look_alike_for_release_12(url)
        )
    frame = frame[np.array(keep, dtype=bool)].drop_duplicates("domain")
    return frame.assign(suffix=[split_host(parse_url(url).host)[2] for url in frame["url"]])


def _other_hosts(roots: pd.DataFrame, homes: pd.DataFrame) -> pd.DataFrame:
    """Home pages on hosts of the chosen sites other than their main host and other than the host of
    the chosen home page: one page per host, in the order of the URLs."""
    rows = roots[roots["domain"].isin(set(homes["domain"]))]
    rows = rows.assign(host=[strip_www(parse_url(url).host) for url in rows["url"]])
    chosen_hosts = {strip_www(parse_url(url).host) for url in homes["url"]}
    other = (rows["host"] != rows["domain"]).to_numpy() & ~rows["host"].isin(chosen_hosts).to_numpy()
    return rows[other].drop_duplicates("host")


def select_additions(
    *,
    crawl_pages: pd.DataFrame,
    idn_pages: pd.DataFrame,
    phishing_urls: Iterable[str],
    reserved_domains: set[str],
    phishing_domains: set[str],
    mix: holdout.Mix,
    min_pages: int,
    idn_phishing_known: int = 0,
    idn_legitimate_known: int = 0,
    max_home_pages: int | None = None,
    subdomain_pages_per_site: int = 0,
    seed: int = config.SEED,
) -> tuple[pd.DataFrame, dict]:
    """Choose the long-tail additions (columns ``url``, ``label``, ``source``, ``domain``) and describe them.

    ``crawl_pages`` and ``idn_pages`` have the columns ``url``, ``kind`` (``root`` or ``deep``) and
    ``domain_pages``. ``reserved_domains`` are the registered domains that evaluation data or
    earlier training data use; ``phishing_domains`` are those that a phishing file lists, which no
    legitimate row may sit on. ``idn_phishing_known`` and ``idn_legitimate_known`` count the URLs
    on internationalised sites that the training data already holds, per class. As many home pages
    are taken as the pools allow (or ``max_home_pages``); every other stratum follows from the mix.
    On top of the mix come up to ``subdomain_pages_per_site`` home pages on other hosts of each
    chosen site, and then the internationalised top-up.
    """
    phishing_all = holdout._candidates(phishing_urls)
    phishing = holdout._capped(
        holdout._shuffled(phishing_all[~phishing_all["domain"].isin(reserved_domains)], seed + 20),
        config.HOLDOUT_PHISHING_PER_SITE,
        "site",
    )
    no_legitimate = reserved_domains | phishing_domains | set(phishing_all["domain"])

    crawl = crawl_pages[crawl_pages["domain_pages"] >= min_pages]
    roots = _legitimate_pool(crawl.loc[crawl["kind"] == "root", "url"], no_legitimate, deep=False)
    homes_all = holdout._shuffled(holdout._main_home_pages(roots), seed + 21)
    deep_all = _legitimate_pool(crawl.loc[crawl["kind"] == "deep", "url"], no_legitimate, deep=True)

    def pools(n_home: int) -> dict[str, pd.DataFrame]:
        homes = homes_all.head(n_home)
        deep = deep_all[~deep_all["domain"].isin(set(homes["domain"]))]
        return {
            "legitimate_bare": homes,
            "legitimate_deep": holdout._capped(holdout._shuffled(deep, seed + 22), 1),
            "phishing_bare": phishing[~phishing["deep"]],
            "phishing_deep": phishing[phishing["deep"]],
        }

    wanted = len(homes_all) if max_home_pages is None else min(len(homes_all), max_home_pages)
    limited_by = None
    n_home = wanted
    while n_home > 0:
        sizes, chosen = _sizes(n_home, mix), pools(n_home)
        short = [name for name in sizes if len(chosen[name]) < sizes[name]]
        if not short:
            break
        limited_by = short[0]
        n_home -= 1
    else:
        raise ValueError("the pools are too small to select any long-tail additions")

    parts = [
        pd.DataFrame(
            {
                "url": chosen[name]["url"].head(sizes[name]).to_numpy(),
                "label": np.int8(1 if name.startswith("phishing") else 0),
                "source": SOURCE_PHISHING if name.startswith("phishing") else SOURCE_PAGES,
            }
        )
        for name in ("legitimate_bare", "legitimate_deep", "phishing_bare", "phishing_deep")
    ]
    selected = pd.concat(parts, ignore_index=True)

    # Other hosts of the chosen sites, a few per site. They come before the internationalised
    # top-up, which counts every legitimate row on an internationalised site.
    other_hosts = _other_hosts(roots, chosen["legitimate_bare"].head(sizes["legitimate_bare"])) if subdomain_pages_per_site > 0 else roots.head(0)
    other_added = holdout._capped(holdout._shuffled(other_hosts, seed + 24), max(subdomain_pages_per_site, 0))
    if len(other_added):
        selected = pd.concat(
            [selected, pd.DataFrame({"url": other_added["url"].to_numpy(), "label": np.int8(0), "source": SOURCE_SUBDOMAIN})],
            ignore_index=True,
        )

    # Internationalised names: legitimate ones are added until both classes have as many.
    on_idn_site = selected["url"].map(lambda url: crawlindex.is_idn_site(parse_url(url).host)).to_numpy()
    idn_phishing = int((on_idn_site & (selected["label"] == 1).to_numpy()).sum())
    idn_legitimate = int((on_idn_site & (selected["label"] == 0).to_numpy()).sum())
    gap = max((idn_phishing_known + idn_phishing) - (idn_legitimate_known + idn_legitimate), 0)
    taken = {host_registered_domain(parse_url(url).host) for url in selected["url"]}
    idn_pool = holdout._shuffled(_idn_candidates(idn_pages, no_legitimate | taken, min_pages), seed + 23)
    per_suffix = int(np.ceil(gap * IDN_MAX_SUFFIX_SHARE))
    top_up = holdout._capped(idn_pool, per_suffix, "suffix").head(gap) if gap else idn_pool.head(0)
    if len(top_up):
        selected = pd.concat(
            [selected, pd.DataFrame({"url": top_up["url"].to_numpy(), "label": np.int8(0), "source": SOURCE_IDN})],
            ignore_index=True,
        )

    combined, cleaning = data.clean(selected)
    if cleaning["rows_out"] != cleaning["rows_in"]:
        raise ValueError(f"long-tail candidates were not clean: {cleaning}")
    combined["domain"] = [host_registered_domain(parse_url(url).host) for url in combined["url"]]
    combined = combined.sort_values(["label", "source", "url"], kind="stable").reset_index(drop=True)
    stats = {
        "seed": seed,
        "rows": int(len(combined)),
        "legitimate_home_pages": int(sizes["legitimate_bare"]),
        "sizes": sizes,
        "available": {
            "legitimate_bare": int(len(homes_all)), "legitimate_deep": int(deep_all["domain"].nunique()),
            "phishing_bare": int((~phishing["deep"]).sum()), "phishing_deep": int(phishing["deep"].sum()),
        },
        "limited_by": limited_by if sizes["legitimate_bare"] < wanted else None,
        "subdomain_pages": {"per_site": int(max(subdomain_pages_per_site, 0)), "available": int(len(other_hosts)), "added": int(len(other_added))},
        "internationalised": {
            "phishing_before": int(idn_phishing_known), "legitimate_before": int(idn_legitimate_known),
            "phishing_in_the_additions": idn_phishing, "legitimate_in_the_additions": idn_legitimate,
            "added": int(len(top_up)), "available": int(len(idn_pool)),
        },
        "by_source": {name: int(count) for name, count in combined["source"].value_counts().items()},
        "distinct_domains": int(combined["domain"].nunique()),
        "rules": {"min_pages": min_pages, "max_home_pages": max_home_pages, "subdomain_pages_per_site": subdomain_pages_per_site, "mix": {
            "phishing": mix.phishing, "phishing_bare": mix.phishing_bare, "legitimate_bare": mix.legitimate_bare}},
    }
    return combined[["url", "label", "source", "domain"]], stats


# --------------------------------------------------------------------------------------------------
# Shortcut check: did the additions teach a one-line rule?
# --------------------------------------------------------------------------------------------------

MAX_RULE_GAIN = 0.01  # a one-line rule of the v1.0 audit may not gain more than one point of accuracy
# The classes of the training data differ in their share of bare URLs; that difference may not grow by
# more than one point. (As first planned the limit was on the move of each class by itself. Additions
# in the mix of validation move the phishing class by 1.18 points, towards the legitimate class,
# because the training split holds more deep phishing URLs than the validation split: decision D-074.)
MAX_BARE_GAP_GROWTH = 0.01
MAX_TELL_BALANCED_ACCURACY = 0.55  # a rule about how a source writes its URLs may not tell the classes apart


def _bare_share(frame: pd.DataFrame, label: int) -> float:
    rows = frame[frame["label"] == label]
    return float(((rows["path_length"] == 0) & (rows["query_length"] == 0)).mean()) if len(rows) else 0.0


def shortcut_check(train: pd.DataFrame, added: pd.DataFrame) -> dict:
    """Three checks with verdicts fixed in advance (``docs/PROGRESS.md``, v1.2 Phase B plan).

    ``train`` is the feature table of the training data before the additions and ``added`` that of
    the additions (both with ``url`` and ``label``).

    * ``old_rules``: the one-line rules of the v1.0 audit, scored on the training data without and
      with the additions; none may gain more than one point of accuracy.
    * ``bare_share``: the share of bare URLs (nothing after the host) in each class of the training
      data, without and with the additions. The difference between the classes may not grow by
      more than one point, so that depth does not become a class signal; the largest move of a
      class by itself is reported next to it.
    * ``writing_tells``: among the additions alone, a rule that only reflects how a source writes
      its URLs (letters outside ASCII in the host, an explicit port) may not tell the classes apart
      with more than 55% balanced accuracy.
    """
    from phishguard import audit

    columns = ["url", "label", "path_length", "query_length"]
    both = pd.concat([train[columns], added[columns]], ignore_index=True)
    before = audit.shortcut_rules(audit.url_structure_table(train["url"]), train["label"])
    after = audit.shortcut_rules(audit.url_structure_table(both["url"]), both["label"])
    rules = [
        {"name": new["name"], "before": old["accuracy"], "after": new["accuracy"], "gain": new["accuracy"] - old["accuracy"]}
        for old, new in zip(before, after, strict=True)
    ]
    old_rules = {"rules": rules, "largest_gain": max(rule["gain"] for rule in rules)}
    old_rules["passed"] = bool(old_rules["largest_gain"] <= MAX_RULE_GAIN)

    bare_share = {
        name: {"before": _bare_share(train, label), "after": _bare_share(both, label)}
        for label, name in ((0, "legitimate"), (1, "phishing"))
    }
    largest_shift = max(abs(entry["after"] - entry["before"]) for entry in bare_share.values())
    gap = {moment: bare_share["legitimate"][moment] - bare_share["phishing"][moment] for moment in ("before", "after")}
    bare_share["largest_shift"] = largest_shift
    bare_share["class_gap"] = gap
    bare_share["passed"] = bool(abs(gap["after"]) <= abs(gap["before"]) + MAX_BARE_GAP_GROWTH)

    phishing = (added["label"] == 1).to_numpy()
    parts = [parse_url(url) for url in added["url"]]
    tells = []
    for name, fires in (
        ("non-ASCII letters in the host", np.array([not part.host.isascii() for part in parts], dtype=bool)),
        ("an explicit port", np.array([bool(part.port) for part in parts], dtype=bool)),
    ):
        if phishing.all() or not phishing.any():  # one class only: nothing to tell apart
            tells.append({"name": name, "legitimate_rate": None, "phishing_rate": None, "balanced_accuracy": 0.5})
            continue
        legitimate_rate, phishing_rate = float(fires[~phishing].mean()), float(fires[phishing].mean())
        tells.append({"name": name, "legitimate_rate": legitimate_rate, "phishing_rate": phishing_rate,
                      "balanced_accuracy": 0.5 + abs(phishing_rate - legitimate_rate) / 2})
    writing_tells = {"rules": tells, "passed": bool(max(rule["balanced_accuracy"] for rule in tells) <= MAX_TELL_BALANCED_ACCURACY)}
    return {
        "old_rules": old_rules,
        "bare_share": bare_share,
        "writing_tells": writing_tells,
        "passed": bool(old_rules["passed"] and bare_share["passed"] and writing_tells["passed"]),
    }


# --------------------------------------------------------------------------------------------------
# The pipeline step: bundle + older phishing file + everything that is reserved -> train_additions_v12.csv
# --------------------------------------------------------------------------------------------------


def load_additions_v12(processed_dir: Path = config.PROCESSED_DIR) -> pd.DataFrame:
    """The saved long-tail additions (same columns as a split)."""
    return data.load_table("train_additions_v12", processed_dir)


def _bundled_pages(name: str, bundled_dir: Path | None) -> pd.DataFrame:
    pages = holdout.load_bundled(name, bundled_dir)
    pages["domain_pages"] = pages["domain_pages"].astype(int)
    return pages


def prepare_additions_v12(
    raw_dir: Path = config.RAW_DIR,
    processed_dir: Path = config.PROCESSED_DIR,
    reports_dir: Path = config.REPORTS_DIR,
    bundled_dir: Path | None = None,
    log: Callable[[str], None] = print,
    expected_sha256: str | None = None,
) -> dict:
    """Select and save the long-tail additions of v1.2.

    Everything that evaluation data or earlier training data uses is reserved: the three splits,
    the additions of v1.1, both hold-outs, every targeted set and the challenge set. Both hold-outs
    must therefore exist already.

    The table is frozen (v1.3): built into the project's data folder it has to come out with
    ``config.ADDITIONS_V12_SHA256``, or the build stops (``expected_sha256`` overrides that).
    """
    from phishguard import additions
    from phishguard.features import build_feature_frame

    for name in (holdout.HOLDOUT_FILENAME, holdout.HOLDOUT_V12_FILENAME, additions.ADDITIONS_FILENAME):
        if not (processed_dir / name).is_file():
            raise FileNotFoundError(
                f"{name} is missing: the long-tail additions are chosen after both hold-outs and the additions of "
                "v1.1, whose registered domains they have to avoid (run `phishguard data`)"
            )
    by_kind = {source.kind: raw_dir / source.filename for source in data.SOURCES}
    older = holdout.read_lines(by_kind["phishing_links"])
    listed = holdout.registered_domains_of(older) | holdout.registered_domains_of(holdout.read_lines(by_kind["phishing_links_newer"]))
    crawl_pages = _bundled_pages(config.BUNDLED_RANDOM_PAGES_V12, bundled_dir)
    idn_pages = _bundled_pages(config.BUNDLED_IDN_PAGES, bundled_dir)

    splits = {name: data.load_split(name, processed_dir) for name in config.SPLIT_NAMES}
    earlier = additions.load_additions(processed_dir)
    reserved: set[str] = set(earlier["domain"])
    for frame in splits.values():
        reserved |= set(frame["domain"])
    reserved |= set(holdout.load_holdout(processed_dir)["domain"])
    reserved |= set(holdout.load_holdout(processed_dir, holdout.HOLDOUT_V12_FILENAME)["domain"])
    reserved |= additions._targeted_domains([*config.TARGETED_SETS.values(), *config.TARGETED_SETS_V12.values(), config.CHALLENGE_PATH])

    training = pd.concat([splits["train"][["url", "label"]], earlier[["url", "label"]]], ignore_index=True)
    on_idn_site = training["url"].map(lambda url: crawlindex.is_idn_site(parse_url(url).host)).to_numpy()
    frame, stats = select_additions(
        crawl_pages=crawl_pages,
        idn_pages=idn_pages,
        phishing_urls=older,
        reserved_domains=reserved,
        phishing_domains=listed,
        mix=holdout.mix_of(splits["validation"]),
        min_pages=config.LONGTAIL_MIN_PAGES,
        idn_phishing_known=int((on_idn_site & (training["label"] == 1).to_numpy()).sum()),
        idn_legitimate_known=int((on_idn_site & (training["label"] == 0).to_numpy()).sum()),
        max_home_pages=config.LONGTAIL_MAX_HOME_PAGES,
        subdomain_pages_per_site=config.LONGTAIL_SUBDOMAIN_PAGES_PER_SITE,
        seed=config.SEED,
    )
    path = processed_dir / ADDITIONS_V12_FILENAME
    frame.to_csv(path, index=False, encoding="utf-8", lineterminator="\n")
    stats["sha256"] = data.check_frozen(
        path, data.frozen_sha256(processed_dir, expected_sha256, config.ADDITIONS_V12_SHA256), "the long-tail training additions of v1.2"
    )
    stats["excluded_domains"] = len(reserved)
    stats["phishing_listed_domains"] = len(listed)
    stats["pool"] = {"crawl_rows": int(len(crawl_pages)), "internationalised_rows": int(len(idn_pages)), "phishing_lines": len(older)}

    def with_features(table: pd.DataFrame) -> pd.DataFrame:
        table = table.reset_index(drop=True)
        return pd.concat([table, build_feature_frame(table["url"].tolist())], axis=1)

    stats["shortcut_check"] = shortcut_check(with_features(training), with_features(frame))
    reports_dir.mkdir(parents=True, exist_ok=True)
    (reports_dir / "train_additions_v12.json").write_text(json.dumps(stats, indent=2), encoding="utf-8", newline="\n")
    sizes = stats["sizes"]
    log(
        f"[data] long-tail additions: {len(frame):,} rows on {stats['distinct_domains']:,} domains "
        f"({sizes['legitimate_bare']:,} home pages, {sizes['legitimate_deep']:,} other pages, "
        f"{stats['subdomain_pages']['added']:,} home pages on other hosts of the sites, "
        f"{stats['internationalised']['added']:,} internationalised names, "
        f"{sizes['phishing_bare'] + sizes['phishing_deep']:,} phishing URLs), SHA-256 {stats['sha256'][:16]}..."
    )
    return stats
