"""The evaluation sets of v1.6 (``docs/BRIEF_V1_6.md``, section 3). None of them is ever fitted on.

``holdout_v16.csv`` (F), the set that decides. Like set E of v1.5 it shares neither its phishing list nor its crawl
month with the training data, and no version has scored a row of it:

* phishing: the domains that CERT Polska first named in December 2026 and that E did not take, one bare host each, on
  no other list that this project reads;
* legitimate: pages of 800 December index blocks that no version has read, by the rules of ``holdout.build_holdout``.

``distrusted_endings_v16.csv`` (N): ordinary sites under ``config.DISTRUSTED_ENDINGS`` that two crawls eight weeks
apart have seen. The index is in alphabetical order, so the sites of one block are neighbours and over half of them
share their first three letters with another. A whole block therefore has one role: its sites were to be trained on
(``additions_v16.py``; dropped, decision D-139), serve development, or belong to the frozen part that judges. A second
collection under the endings that phishing uses most was for training only; none of its blocks touches one of the first.

Two things to know when reading the results. The random blocks of F leave out the blocks that were read for N, so F holds
too few ordinary pages under these endings (decision D-138). And in N 45% of the sites are known by a deeper page: read
home pages and deeper pages apart before comparing two models on it (decision D-139).

``lure_names_v16.csv`` (L): invented lure names, look-alikes of widely used names made by rule and lure words on hosting
platforms, each bare and with the pages of real ordinary sites behind it. The names are invented, the pages are not.

All are built together, each is frozen by a SHA-256 in ``config``, and a result that differs from a frozen set is
refused before any file is written.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable, Iterable
from pathlib import Path

import numpy as np
import pandas as pd

from phishguard import config, data, holdout, holdout_v14, holdout_v15, idn
from phishguard.features import host_registered_domain, is_ip_host, parse_url, validate_url
from phishguard.integrity import sha256_file

FILENAME = "holdout_v16.csv"
SITES_FILENAME = "distrusted_endings_v16.csv"
LURES_FILENAME = "lure_names_v16.csv"
FILENAMES = (FILENAME, SITES_FILENAME, LURES_FILENAME)
REPORT = "holdout_v16.json"
SEED = config.SEED + 40
#: Tables whose registered domains the sets must avoid, besides the three splits.
EARLIER_TABLES = (*holdout_v15.EARLIER_TABLES, "holdout_v15", "metamask_december_v15", "train_additions_v15")

#: The roles of the index blocks of one ending, in the order of a hash: three blocks give one each, six give 3, 2 and 1.
_ROLES = ("training", "frozen", "development", "training", "frozen", "training")

PAGES_PER_LURE = 4
LURE_KINDS = ("foreign letter", "digit", "letter pair", "typing error", "hosted lure")
LURE_PLATFORMS = ("blogspot.com", "wordpress.com", "weebly.com", "wixsite.com", "github.io", "netlify.app", "web.app", "pages.dev", "webflow.io", "godaddysites.com")
_LURE_WORDS = ("secure", "account", "verify", "login", "update", "billing", "password", "signin", "wallet", "confirm")
_PLAIN_WORDS = ("desk", "center", "team", "help", "portal", "office", "service", "notice", "page", "online")
#: Cyrillic letters that look like Latin ones, by code point: a, c, e, i, o, p, x, y.
_TWINS = {"a": chr(0x430), "c": chr(0x441), "e": chr(0x435), "i": chr(0x456), "o": chr(0x43E), "p": chr(0x440), "x": chr(0x445), "y": chr(0x443)}
_DIGITS = {"o": "0", "l": "1", "i": "1", "e": "3", "s": "5"}
_PAIRS = {"m": "rn", "w": "vv"}


def parts_of_blocks(ending: str, blocks: Iterable[int]) -> dict[int, str]:
    """The role of every index block of one ending. The order of the blocks in the index plays no part."""
    order = sorted({int(block) for block in blocks}, key=lambda block: hashlib.sha256(f"v1.6:{ending}:{block}".encode()).hexdigest())
    return {block: _ROLES[position % len(_ROLES)] for position, block in enumerate(order)}


def known_domains(processed_dir: Path) -> set[str]:
    """The registered domains of every table and fixed set that exists before v1.6, and the names of the set of sold
    endings, whose registered domain (``uk.com``) is not their own: compare those with :func:`is_free`."""
    known = {str(name) for split in config.SPLIT_NAMES for name in data.load_split(split, processed_dir)["domain"]} | holdout_v14._set_domains()
    for name in EARLIER_TABLES:
        if not (processed_dir / f"{name}.csv").is_file():
            raise FileNotFoundError(f"{name}.csv is missing: the sets of v1.6 are built after every other table, because they have to avoid their registered domains")
        known |= set(data.load_table(name, processed_dir)["domain"].astype(str))
    sold = processed_dir / holdout_v15.SOLD_FILENAME
    if not sold.is_file():
        raise FileNotFoundError(f"{sold.name} is missing: the sets of v1.6 are built after it")
    return known | set(pd.read_csv(sold)["name"])


def is_free(host: str, taken: set[str]) -> bool:
    """Neither the registered domain of the host nor, under a sold ending, its name is taken."""
    return host_registered_domain(host) not in taken and holdout_v15.sold_name(host) not in taken


def domains_list(raw_dir: Path) -> pd.DataFrame:
    """``host`` and registered ``domain`` of every usable entry of the list of phishing domains, sorted."""
    names = {source.kind: source.filename for source in data.SOURCES}
    hosts = sorted({line.strip().lower() for line in (raw_dir / names["phishing_domains"]).read_text(encoding="utf-8", errors="replace").splitlines()} - {""})
    frame = pd.DataFrame({"host": [host for host in hosts if validate_url(f"https://{host}/").ok and not is_ip_host(host)]})
    return frame.assign(domain=frame["host"].map(host_registered_domain))


def other_lists_without_domains(raw_dir: Path) -> set[str]:
    """The registered domains of the link lists and of MetaMask's list."""
    names = {source.kind: source.filename for source in data.SOURCES}
    links = [url for kind in holdout_v15._LINK_LISTS for url in holdout.read_lines(raw_dir / names[kind])]
    found = {host_registered_domain(parse_url(url).host.lower()) for url in links if validate_url(url).ok}
    found |= {host_registered_domain(host) for kind in ("metamask", "metamask_december") for host in holdout_v15.load_metamask(raw_dir / names[kind])}
    return found


def other_lists(raw_dir: Path) -> set[str]:
    """The registered domains of every phishing list that this project reads, but for CERT Polska's."""
    return other_lists_without_domains(raw_dir) | set(domains_list(raw_dir)["domain"])


def _unlisted(pages: pd.DataFrame, listed: set[str]) -> pd.DataFrame:
    """The crawled pages whose registered domain is on no phishing list."""
    return pages[np.array([host_registered_domain(parse_url(url).host) not in listed for url in pages["url"]], dtype=bool)]


def load_sites(bundled_dir: Path | None = None) -> pd.DataFrame:
    """Sites under distrusted endings as the two snapshots hold them: enough pages in the two crawls, one role each.
    The second snapshot, more sites under the endings that phishing uses most, is for training only."""
    first, more = (holdout.load_bundled(name, bundled_dir) for name in (config.BUNDLED_DISTRUSTED_V16, config.BUNDLED_DISTRUSTED_MORE_V16))
    more = more[~more["name"].isin(first["name"])]
    frame = pd.concat([first.assign(part=""), more.assign(part="training")], ignore_index=True)
    pages = frame["domain_pages"].astype(int) + frame["october_pages"].astype(int)
    frame = frame[pages >= config.HOLDOUT_MIN_SITE_PAGES].copy()
    frame["block"] = frame["block"].astype(int)
    open_roles = frame[frame["part"] == ""]
    roles = {ending: parts_of_blocks(ending, blocks) for ending, blocks in open_roles.groupby("ending")["block"]}
    frame.loc[open_roles.index, "part"] = [roles[ending][block] for ending, block in zip(open_roles["ending"], open_roles["block"], strict=True)]
    return frame.sort_values("name", kind="stable").reset_index(drop=True)


def _build_f(cert: pd.DataFrame, lists: set[str], known: set[str], pages: pd.DataFrame) -> tuple[pd.DataFrame, dict]:
    late, unusable = cert.loc[cert["first"] >= config.HOLDOUT_V15_FROM, "host"], known | lists
    pool = holdout_v15._one_host_per_domain([host for host in late if is_free(host, unusable)], SEED)
    legitimate = config.HOLDOUT_V16_HOME_PAGES + config.HOLDOUT_V16_OTHER_PAGES
    rows = config.HOLDOUT_V16_PHISHING + legitimate
    mix = holdout.Mix(phishing=config.HOLDOUT_V16_PHISHING / rows, phishing_bare=1.0, legitimate_bare=config.HOLDOUT_V16_HOME_PAGES / legitimate, legitimate_deep_news=0.0)
    listed = lists | set(cert["domain"])  # an ordinary page must be on no list of any date
    clean = _unlisted(pages, listed)
    frame, stats = holdout.build_holdout(
        phishing_urls=[f"https://{host}/" for host in pool["host"].head(config.HOLDOUT_V16_PHISHING)],
        crawl_pages=clean, news_urls=[], known_domains=known, mix=mix, n_rows=rows, seed=SEED,
    )
    if stats["limited_by"] or len(frame) != rows:
        raise ValueError(f"the pool of {stats['limited_by']} is too small for the set of v1.6 ({stats['available']}, wanted {rows} rows)")
    frame.loc[frame["label"] == 1, "source"] = "cert_polska"
    return frame, {**stats, "phishing_domains_available": int(len(pool))}


def _build_n(sites: pd.DataFrame, taken: set[str]) -> pd.DataFrame:
    chosen = sites[(sites["part"] != "training") & ~sites["name"].isin(taken)]
    frame = pd.DataFrame({"url": chosen["url"], "label": 0, "source": "commoncrawl", "domain": chosen["name"], "ending": chosen["ending"], "kind": chosen["kind"],
                          "part": chosen["part"], "block": chosen["block"]})
    return frame.sort_values(["part", "url"], kind="stable").reset_index(drop=True)


def _imitated_names(ranks: dict[str, int], rng: np.random.Generator) -> list[tuple[str, str]]:
    """(name, ending) of widely used domains in a seeded order; names that an earlier fixed set imitates are left out."""
    noted: set[str] = set()
    for sets in (config.TARGETED_SETS, config.TARGETED_SETS_V12, config.TARGETED_SETS_V13):
        for path in sets.values():
            noted |= set(re.findall(r"[a-z]{4,}", " ".join(pd.read_csv(path, dtype=str, keep_default_na=False).to_numpy().ravel()).lower()))
    names: dict[str, str] = {}
    for domain in sorted((domain for domain, rank in ranks.items() if rank <= config.LURE_NAMES_V16_TOP), key=ranks.get):
        name, _, ending = domain.partition(".")
        if name.isascii() and name.isalpha() and 7 <= len(name) <= 16 and name not in noted:
            names.setdefault(name, ending)
    order = sorted(names)
    return [(order[index], names[order[index]]) for index in rng.permutation(len(order))]


def _imitate(name: str, kind: str, rng: np.random.Generator) -> str | None:
    """The name with one trick applied; None when the name offers no place for it."""
    if kind == "typing error":
        at = int(rng.integers(1, len(name) - 1))
        made = {0: name[:at] + name[at] + name[at:], 1: name[:at] + name[at + 1:], 2: name[:at] + name[at + 1] + name[at] + name[at + 2:]}[int(rng.integers(3))]
        return made if made != name else None
    table = {"foreign letter": _TWINS, "digit": _DIGITS, "letter pair": _PAIRS}[kind]
    places = [index for index, letter in enumerate(name) if letter in table]
    if not places:
        return None
    at = places[int(rng.integers(len(places)))]
    return name[:at] + table[name[at]] + name[at + 1:]


def _build_l(ranks: dict[str, int], pages: pd.DataFrame, listed: set[str]) -> pd.DataFrame:
    rng = np.random.default_rng(SEED + 1)
    wanted = config.LURE_NAMES_V16_PER_KIND
    hosts: list[tuple[str, str, str]] = []  # (host, kind, imitated name)
    names = _imitated_names(ranks, rng)
    position = 0
    for kind in LURE_KINDS[:-1]:
        found = 0
        while found < wanted:
            if position >= len(names):
                raise ValueError(f"the pool of widely used names is too small for the lure names of v1.6 ({kind}: {found} of {wanted})")
            (name, ending), position = names[position], position + 1
            made = _imitate(name, kind, rng)
            host = f"{made}.{ending}" if made else ""
            if not host or not validate_url(f"https://{host}/").ok or host in ranks:
                continue
            # every other foreign letter is written the way it is sent ("xn--...")
            hosts.append((idn.to_wire(host) if kind == "foreign letter" and found % 2 else host, kind, name))
            found += 1
    seen: set[str] = set()
    while len(seen) < wanted:
        first, second = rng.choice(len(_LURE_WORDS), 2, replace=False)
        host = f"{_LURE_WORDS[first]}-{_LURE_WORDS[second]}-{_PLAIN_WORDS[int(rng.integers(len(_PLAIN_WORDS)))]}.{LURE_PLATFORMS[len(seen) % len(LURE_PLATFORMS)]}"
        if host not in seen:
            seen.add(host)
            hosts.append((host, "hosted lure", ""))
    deep = _unlisted(pages[pages["kind"] == "deep"], listed)
    behind = sorted({rest for rest in deep["url"].str.replace(r"^https?://[^/?#]+", "", regex=True) if len(rest) > 1 and validate_url(f"https://example.org{rest}").ok})
    rows = []
    for host, kind, name in hosts:
        rows.append((f"https://{host}/", kind, "nothing", host, name))
        rows += [(f"https://{host}{behind[index]}", kind, "ordinary page", host, name) for index in rng.choice(len(behind), PAGES_PER_LURE, replace=False)]
    frame = pd.DataFrame(rows, columns=["url", "kind", "behind", "host", "imitates"])
    return frame.assign(label=1, source="invented", domain=frame["host"].map(host_registered_domain))[["url", "label", "source", "domain", "kind", "behind", "host", "imitates"]]


def prepare_holdout_v16(
    raw_dir: Path = config.RAW_DIR,
    processed_dir: Path = config.PROCESSED_DIR,
    reports_dir: Path = config.REPORTS_DIR,
    bundled_dir: Path | None = None,
    log: Callable[[str], None] = print,
) -> dict:
    """Build the sets and their report. Any difference from a frozen set stops the build before a file changes."""
    raw_dir, processed_dir, reports_dir = Path(raw_dir), Path(processed_dir), Path(reports_dir)
    known = known_domains(processed_dir)
    cert, lists = holdout_v15.load_cert_polska(bundled_dir), other_lists(raw_dir)
    listed = lists | set(cert["domain"])
    pages = holdout.load_bundled(config.BUNDLED_RANDOM_PAGES_V16, bundled_dir)
    pages["domain_pages"] = pages["domain_pages"].astype(int)
    ranks = data.load_tranco(raw_dir / next(source.filename for source in data.SOURCES if source.kind == "tranco"))

    f, stats = _build_f(cert, lists, known, pages)
    n = _build_n(load_sites(bundled_dir), known | listed | set(f["domain"]))
    lures = _build_l(ranks, pages, listed)

    pins = {FILENAME: config.HOLDOUT_V16_SHA256, SITES_FILENAME: config.DISTRUSTED_SITES_V16_SHA256, LURES_FILENAME: config.LURE_NAMES_V16_SHA256}
    processed_dir.mkdir(parents=True, exist_ok=True)
    trials = {name: (processed_dir / name).with_suffix(".partial") for name in FILENAMES}
    digests: dict[str, str] = {}
    try:
        for name, frame in zip(FILENAMES, (f, n, lures), strict=True):
            frame.to_csv(trials[name], index=False, encoding="utf-8", lineterminator="\n")
            digests[name] = sha256_file(trials[name])
            if pins[name] and digests[name] != pins[name]:
                raise data.HashMismatchError(f"{name} would have SHA-256 {digests[name]}, but the frozen set is {pins[name]}. It is evaluation data: it must not change after it was frozen.")
        for name, trial in trials.items():
            trial.replace(processed_dir / name)
    finally:
        for trial in trials.values():
            trial.unlink(missing_ok=True)

    report = {
        "files": {name: {"rows": len(frame), "sha256": digests[name]} for name, frame in zip(FILENAMES, (f, n, lures), strict=True)},
        "crawl": config.HOLDOUT_DECEMBER_CRAWL_ID, "earlier_crawl": config.HOLDOUT_V12_CRAWL_ID,
        "phishing_first_listed_from": config.HOLDOUT_V15_FROM,
        "excluded_domains_of_existing_tables_and_sets": len(known), "excluded_domains_of_other_phishing_lists": len(lists),
        "f": stats,
        "n": {part: {"sites": int(len(rows)), "endings": int(rows["ending"].nunique()), "home pages": int((rows["kind"] == "home").sum())} for part, rows in n.groupby("part")},
        "l": {kind: {"hosts": int(rows["host"].nunique()), "rows": int(len(rows))} for kind, rows in lures.groupby("kind")},
    }
    reports_dir.mkdir(parents=True, exist_ok=True)
    (reports_dir / REPORT).write_text(json.dumps(report, indent=2), encoding="utf-8", newline="\n")
    for name, entry in report["files"].items():
        log(f"[data] {name}: {entry['rows']:,} rows, SHA-256 {entry['sha256'][:16]}...")
    return report
