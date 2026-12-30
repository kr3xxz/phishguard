"""The three evaluation sets of v1.5 (``docs/BRIEF_V1_5.md``, section 3). None of them is ever fitted on.

``holdout_v15.csv`` (E), the set that decides. It shares neither its phishing list nor its crawl month with
the training data:

* phishing: hosts on registered domains that the warning list of CERT Polska first named in December 2026
  (the list as it was read reaches back to 22 June), one host a domain, none on another list that this
  project reads. The list holds hosts only, so every row is a bare host;
* legitimate: pages of December index blocks that no earlier set has read, by the rules and in the numbers
  of ``holdout_december.py``.

``sold_endings_v15.csv`` (S): home pages of ordinary sites and hosts from the phishing lists under endings
that are sold as domain names (``config.SOLD_ENDINGS``), one bare row a name. A hash of the name puts it
into the half for development or into the frozen half.

``metamask_december_v15.csv`` (M): domains that MetaMask's block list added after the state that supplies
training additions. It shares its list with them, so it is a second opinion.

All three are built together, each is frozen by a SHA-256 in ``config``, and a result that differs from a
frozen set is refused before any file is written.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Iterable
from pathlib import Path

import numpy as np
import pandas as pd

from phishguard import config, data, holdout, holdout_v14
from phishguard.features import host_registered_domain, is_ip_host, parse_url, strip_www, validate_url
from phishguard.integrity import sha256_file

FILENAME = "holdout_v15.csv"
SOLD_FILENAME = "sold_endings_v15.csv"
METAMASK_FILENAME = "metamask_december_v15.csv"
FILENAMES = (FILENAME, SOLD_FILENAME, METAMASK_FILENAME)
REPORT = "holdout_v15.json"
SEED = config.SEED + 22
#: Tables whose registered domains the sets must avoid, besides the three splits.
EARLIER_TABLES = ("train_additions", "train_additions_v12", "holdout", "holdout_v12", "holdout_v13", "holdout_v14", "holdout_v14_december", "longtail_august")
_LINK_LISTS = ("phishing_links", "phishing_links_newer", "phishing_links_december")


def half_of(name: str) -> str:
    """The half of S that a name belongs to: decided by the name alone."""
    return "frozen" if hashlib.sha256(f"v1.5:{name}".encode()).digest()[0] % 2 else "development"


def sold_name(host: str) -> str:
    """The name that was bought under a sold ending: ``shop.firm.uk.com`` -> ``firm.uk.com``; "" for any other host."""
    labels = host.lower().strip(".").split(".")
    return ".".join(labels[-3:]) if len(labels) >= 3 and ".".join(labels[-2:]) in config.SOLD_ENDINGS else ""


def load_cert_polska(bundled_dir: Path | None = None) -> pd.DataFrame:
    """The warning list as it was read: ``host``, ``listed``, its registered ``domain`` and the day on which
    that domain first appears (``first``). Entries that are no host name are dropped."""
    frame = holdout.load_bundled(config.BUNDLED_CERT_POLSKA, bundled_dir)
    frame = frame[[validate_url(f"https://{host}/").ok and not is_ip_host(host) for host in frame["host"]]].copy()
    frame["domain"] = frame["host"].map(host_registered_domain)
    frame["first"] = frame.groupby("domain")["listed"].transform("min")
    return frame.reset_index(drop=True)


def load_metamask(path: Path) -> list[str]:
    """The blocked hosts of one state of MetaMask's list, sorted, without entries that are no host name."""
    hosts = {str(host).strip().lower() for host in json.loads(Path(path).read_text(encoding="utf-8"))["blacklist"]}
    return sorted(host for host in hosts if validate_url(f"https://{host}/").ok and not is_ip_host(host))


def _one_host_per_domain(hosts: Iterable[str], seed: int) -> pd.DataFrame:
    """A seeded choice of one host for each registered domain, in a seeded order."""
    frame = pd.DataFrame({"host": sorted(set(hosts))})
    frame["domain"] = frame["host"].map(host_registered_domain)
    frame = frame.iloc[np.random.default_rng(seed).permutation(len(frame))]
    return frame.drop_duplicates("domain").reset_index(drop=True)


def _tables(processed_dir: Path) -> pd.DataFrame:
    """URL and registered domain of every row of every existing table."""
    parts = [data.load_split(name, processed_dir)[["url", "domain"]] for name in config.SPLIT_NAMES]
    for name in EARLIER_TABLES:
        if not (processed_dir / f"{name}.csv").is_file():
            raise FileNotFoundError(f"{name}.csv is missing: the sets of v1.5 are built after every other table, because they have to avoid their registered domains")
        parts.append(data.load_table(name, processed_dir)[["url", "domain"]])
    return pd.concat(parts, ignore_index=True)


def _build_e(cert: pd.DataFrame, other_lists: set[str], known: set[str], pages: pd.DataFrame) -> tuple[pd.DataFrame, dict]:
    late = cert[(cert["first"] >= config.HOLDOUT_V15_FROM) & ~cert["domain"].isin(known | other_lists)]
    pool = _one_host_per_domain(late["host"], SEED)
    legitimate = config.HOLDOUT_V15_HOME_PAGES + config.HOLDOUT_V15_OTHER_PAGES
    rows = config.HOLDOUT_V15_PHISHING + legitimate
    mix = holdout.Mix(phishing=config.HOLDOUT_V15_PHISHING / rows, phishing_bare=1.0, legitimate_bare=config.HOLDOUT_V15_HOME_PAGES / legitimate, legitimate_deep_news=0.0)
    on_a_list = other_lists | set(cert["domain"])  # an ordinary page must be on no list of any date
    clean_pages = pages[[host_registered_domain(parse_url(url).host) not in on_a_list for url in pages["url"]]]
    frame, stats = holdout.build_holdout(
        phishing_urls=[f"https://{host}/" for host in pool["host"].head(config.HOLDOUT_V15_PHISHING)],
        crawl_pages=clean_pages, news_urls=[], known_domains=known, mix=mix, n_rows=rows, seed=SEED,
    )
    if stats["limited_by"] or len(frame) != rows:
        raise ValueError(f"the pool of {stats['limited_by']} is too small for the set of v1.5 ({stats['available']}, wanted {rows} rows)")
    frame.loc[frame["label"] == 1, "source"] = "cert_polska"
    return frame, {**stats, "phishing_domains_available": int(len(pool))}


def _build_s(tables: pd.DataFrame, listed_hosts: Iterable[str], pages: pd.DataFrame) -> pd.DataFrame:
    used = {sold_name(parse_url(url).host) for url in tables["url"]}
    phishing = {sold_name(host) for host in listed_hosts} - used - {""}
    shown = pages[pages["domain_pages"] >= config.HOLDOUT_MIN_SITE_PAGES]
    legitimate = {sold_name(strip_www(parse_url(url).host)) for url in shown["url"]} - used - phishing - {""}
    rows = [(f"https://{name}/", label, source, name) for names, label, source in ((legitimate, 0, "commoncrawl"), (phishing, 1, "phishing_lists")) for name in names]
    frame = pd.DataFrame(rows, columns=["url", "label", "source", "name"])
    frame = frame[[validate_url(url).ok for url in frame["url"]]]
    frame["half"] = frame["name"].map(half_of)
    return frame.sort_values(["half", "label", "url"], kind="stable").reset_index(drop=True)


def _build_m(november: list[str], december: list[str], taken: set[str]) -> pd.DataFrame:
    old = {host_registered_domain(host) for host in november} | taken
    pool = _one_host_per_domain((host for host in december if host_registered_domain(host) not in old), SEED + 1)
    if len(pool) < config.METAMASK_DECEMBER_V15_ROWS:
        raise ValueError(f"the pool of new MetaMask domains is too small ({len(pool)}, wanted {config.METAMASK_DECEMBER_V15_ROWS})")
    chosen = pool.head(config.METAMASK_DECEMBER_V15_ROWS)
    frame = pd.DataFrame({"url": [f"https://{host}/" for host in chosen["host"]], "label": 1, "source": "metamask", "domain": chosen["domain"]})
    return frame.sort_values("url", kind="stable").reset_index(drop=True)


def prepare_holdout_v15(
    raw_dir: Path = config.RAW_DIR,
    processed_dir: Path = config.PROCESSED_DIR,
    reports_dir: Path = config.REPORTS_DIR,
    bundled_dir: Path | None = None,
    log: Callable[[str], None] = print,
) -> dict:
    """Build the three sets and their report. Any difference from a frozen set stops the build before a file changes."""
    raw_dir, processed_dir, reports_dir = Path(raw_dir), Path(processed_dir), Path(reports_dir)
    names = {source.kind: source.filename for source in data.SOURCES}
    tables = _tables(processed_dir)
    known = set(tables["domain"].astype(str)) | holdout_v14._set_domains()
    cert = load_cert_polska(bundled_dir)
    november, december = (load_metamask(raw_dir / names[kind]) for kind in ("metamask", "metamask_december"))
    links = [url for kind in _LINK_LISTS for url in holdout.read_lines(raw_dir / names[kind])]
    link_hosts = {parse_url(url).host.lower() for url in links if validate_url(url).ok}
    link_domains = {host_registered_domain(host) for host in link_hosts}
    metamask_domains = {host_registered_domain(host) for host in (*november, *december)}

    e, stats = _build_e(cert, link_domains | metamask_domains, known, _pages(config.BUNDLED_RANDOM_PAGES_V15, bundled_dir))
    s = _build_s(tables, (*link_hosts, *november, *december, *cert["host"]), _pages(config.BUNDLED_SOLD_ENDINGS_V15, bundled_dir))
    m = _build_m(november, december, known | link_domains | set(cert["domain"]) | set(e["domain"]))

    pins = {FILENAME: config.HOLDOUT_V15_SHA256, SOLD_FILENAME: config.SOLD_ENDINGS_V15_SHA256, METAMASK_FILENAME: config.METAMASK_DECEMBER_V15_SHA256}
    processed_dir.mkdir(parents=True, exist_ok=True)
    trials = {name: (processed_dir / name).with_suffix(".partial") for name in FILENAMES}
    digests: dict[str, str] = {}
    try:
        for name, frame in zip(FILENAMES, (e, s, m), strict=True):
            frame.to_csv(trials[name], index=False, encoding="utf-8", lineterminator="\n")
            digests[name] = sha256_file(trials[name])
            if pins[name] and digests[name] != pins[name]:
                raise data.HashMismatchError(f"{name} would have SHA-256 {digests[name]}, but the frozen set is {pins[name]}. It is evaluation data: it must not change after it was frozen.")
        for name, trial in trials.items():
            trial.replace(processed_dir / name)
    finally:
        for trial in trials.values():
            trial.unlink(missing_ok=True)

    count = {f"{half}_{kind}": int(((s["half"] == half) & (s["label"] == label)).sum()) for half in ("development", "frozen") for label, kind in ((0, "legitimate"), (1, "phishing"))}
    report = {
        "files": {name: {"rows": len(frame), "phishing": int(frame["label"].sum()), "sha256": digests[name]} for name, frame in zip(FILENAMES, (e, s, m), strict=True)},
        "crawl": config.HOLDOUT_DECEMBER_CRAWL_ID,
        "phishing_first_listed_from": config.HOLDOUT_V15_FROM,
        "cert_polska_list_from": str(cert["listed"].min()), "cert_polska_list_to": str(cert["listed"].max()),
        "excluded_domains_of_existing_tables_and_sets": len(known),
        "excluded_domains_of_other_phishing_lists": len(link_domains | metamask_domains),
        "e": stats, "s": count, "metamask_commits": [config.METAMASK_COMMIT, config.METAMASK_DECEMBER_COMMIT],
    }
    reports_dir.mkdir(parents=True, exist_ok=True)
    (reports_dir / REPORT).write_text(json.dumps(report, indent=2), encoding="utf-8", newline="\n")
    for name, entry in report["files"].items():
        log(f"[data] {name}: {entry['rows']:,} rows, {entry['phishing']:,} of them phishing, SHA-256 {entry['sha256'][:16]}...")
    return report


def _pages(name: str, bundled_dir: Path | None) -> pd.DataFrame:
    frame = holdout.load_bundled(name, bundled_dir)
    frame["domain_pages"] = frame["domain_pages"].astype(int)
    return frame
