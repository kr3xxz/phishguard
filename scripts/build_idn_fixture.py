"""Assemble ``tests/fixtures/legit_idn.csv`` (run once, before any model change of v1.2).

Real home pages whose registered domain is an internationalised name (Cyrillic, Chinese, Arabic,
accented Latin, ...), taken from the pages that Common Crawl fetched successfully in October 2026
(``bundled/commoncrawl_CC-MAIN-2026-43_idn_pages.csv.gz``). They are legitimate by presumption, like
every crawled page in this project: a public crawler fetched the home page with HTTP 200 and found
more pages of the same site. Nothing is visited here; the URLs are text.

Rules:
* home pages only, of sites that show at least ``MIN_SITE_PAGES`` crawled pages in their index block
  (the rule of the hold-outs);
* the home page of the site itself (``www.`` or no subdomain), one per registered domain: numbered
  and regional subdomains of one name are left out;
* no registered domain that a split, a hold-out, the training additions of v1.1 or one of the two
  phishing files knows; no user-content platform;
* no brand look-alike and no label in two alphabets: those are what the model is meant to flag, and
  a crawled page on such a name is more likely a parked typo domain than an ordinary site;
* spread: at most ``PER_SUFFIX`` rows per public suffix and ``PER_SCRIPT`` rows per alphabet group,
  in a seeded order;
* the rows that are left are read one by one; what is removed by hand is listed in
  ``REMOVED_BY_HAND`` with the reason.

Usage:  .venv\\Scripts\\python.exe -I scripts\\build_idn_fixture.py [--review FILE]
        (--review writes every chosen row with its decoded name to FILE and leaves the set alone)
"""

from __future__ import annotations

import argparse
import csv
import sys
from collections import Counter

import numpy as np
import pandas as pd

from phishguard import additions, config, crawlindex, data, holdout, hosting, idn
from phishguard.features import extract_features, host_registered_domain, parse_url, split_host, strip_www, validate_url

MIN_SITE_PAGES = config.HOLDOUT_MIN_SITE_PAGES
PER_SUFFIX = 30
PER_SCRIPT = 110
_ADULT = "adult content: 'legitimate' cannot be presumed from a crawled page"
_GAMBLING = "gambling, betting, lottery or get-rich-quick name: 'legitimate' cannot be presumed"
#: Registered domain -> why the row was taken out. All 466 chosen rows were read on 2026-12-03 with
#: their decoded names, before any model had scored the set. The rows are removed after the choice,
#: so every row that is left is one that was read.
REMOVED_BY_HAND: dict[str, str] = {
    **dict.fromkeys(
        (
            "xn--e1afbimzh3a.cc", "xn--e1afprfv.cc", "xn--icko8e1g0c.com", "xn--ickth384z.jp",
            "xn--t8j0a1r6dk4a3gze3b3647g0r0a9m7d.biz", "xn--odka2157b.asia",
        ),
        _ADULT,
    ),
    **dict.fromkeys(
        (
            "xn----7sbkofbbj4akz.xn--90ae", "xn--qn1bx5w2ifvrmbje.info", "xn--vf4b27jfqja61l.info",
            "xn--ptt-k86ep5h5r8a.tw", "xn--sou957aj9ec2v.tw", "xn--rsg-db9d428qm56ae6e.tw", "xn--7or07uj8qxpglk6b.tw",
            "xn--ykqz24atuupz0b.tw", "xn--tu-jg0d461d.tw", "xn--99-3qi8lod.com", "xn--999-3mley7k0f.site",
            "xn--82cz3bcub1a.site", "xn--c3c2a0abyx1e9d.site", "xn--q3cpdtb4d.xyz", "xn--o3cwh9a2gkd.xyz",
            "xn--q3cbbh9bb9c9a0p.xyz", "bangkuviplgt.xn--6frz82g", "kantorcuanaw.xn--6frz82g",
            "kantorcuansamping.xn--6frz82g", "neon4d.xn--6frz82g", "xn--fx-mg4aog2a2n0e.net",
            "xn-------43daaeddmimodcbpflrixc7b5bllo6b5cdhb2r0fe.xn--p1acf",
        ),
        _GAMBLING,
    ),
    "xn--8657-bbj4cdb2aa3mc.xn--h2brj9c": "the name is not a word (letters interleaved with digits)",
}


def candidates() -> tuple[pd.DataFrame, Counter]:
    """Every eligible home page with its registered domain, suffix and alphabet group; and what was dropped."""
    pages = holdout.load_bundled(config.BUNDLED_IDN_PAGES_OCTOBER)
    pages["domain_pages"] = pages["domain_pages"].astype(int)
    dropped: Counter[str] = Counter()

    reserved: set[str] = set()
    for name in config.SPLIT_NAMES:
        reserved |= set(data.load_split(name)["domain"])
    reserved |= set(holdout.load_holdout()["domain"])
    reserved |= set(holdout.load_holdout(filename=holdout.HOLDOUT_V12_FILENAME)["domain"])
    reserved |= set(additions.load_additions()["domain"])
    for kind in ("phishing_links", "phishing_links_newer"):
        source = next(item for item in data.SOURCES if item.kind == kind)
        reserved |= holdout.registered_domains_of(holdout.read_lines(config.RAW_DIR / source.filename))

    rows: dict[str, dict] = {}
    for page in pages.sort_values("url", kind="stable").itertuples():
        check = validate_url(page.url)
        if not check.ok:
            dropped["not an analysable URL"] += 1
            continue
        parsed = parse_url(check.url)
        domain = host_registered_domain(parsed.host)
        if page.kind != "root" or data._is_deep(parsed):
            dropped["not a home page"] += 1
        elif not crawlindex.is_idn_site(parsed.host):
            dropped["registered domain is not internationalised"] += 1
        elif strip_www(parsed.host) != domain:
            dropped["home page of a subdomain, not of the site itself"] += 1
        elif page.domain_pages < MIN_SITE_PAGES:
            dropped[f"fewer than {MIN_SITE_PAGES} crawled pages of the site"] += 1
        elif domain in reserved:
            dropped["domain known to a split, a hold-out, the additions or a phishing file"] += 1
        elif hosting.is_user_content(parsed.host):
            dropped["user-content platform"] += 1
        elif idn.site_script(parsed.host) in ("mixed", "other", "plain"):
            dropped["label in two alphabets, or no alphabet"] += 1
        elif any(extract_features(check.url)[name] for name in ("brand_in_domain", "brand_in_subdomain", "brand_typo")):
            dropped["brand look-alike"] += 1
        elif domain in rows:
            dropped["second address of the same home page (http and https, with and without www)"] += 1
        else:
            rows[domain] = {
                "url": check.url, "domain": domain, "suffix": split_host(parsed.host)[2],
                "script": idn.site_script(parsed.host), "pages": int(page.domain_pages),
            }
    return pd.DataFrame(sorted(rows.values(), key=lambda row: row["url"])), dropped


def choose(frame: pd.DataFrame) -> pd.DataFrame:
    """Seeded order, then the two caps: per public suffix and per alphabet group."""
    order = np.random.default_rng(config.SEED).permutation(len(frame))
    shuffled = frame.iloc[order]
    capped = shuffled[shuffled.groupby("suffix", sort=False).cumcount() < PER_SUFFIX]
    capped = capped[capped.groupby("script", sort=False).cumcount() < PER_SCRIPT]
    return capped.sort_values("url", kind="stable").reset_index(drop=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--review", metavar="FILE", help="write the chosen rows with their decoded names to FILE (UTF-8) and nothing else")
    arguments = parser.parse_args()
    sys.stdout.reconfigure(errors="backslashreplace")
    target = config.TARGETED_SETS_V12["legit_idn"]
    if target.exists() and not arguments.review:
        print(f"{target.name} already exists; the set is frozen and is not overwritten")
        return 1

    pool, dropped = candidates()
    chosen = choose(pool)
    print(f"eligible home pages: {len(pool):,} on as many registered domains; chosen by the caps: {len(chosen):,}")
    for reason, count in sorted(dropped.items(), key=lambda item: -item[1]):
        print(f"  dropped {count:>7,}  {reason}")
    if not arguments.review:  # the review list shows what the caps chose; the set leaves out what the reading removed
        by_hand = chosen["domain"].map(REMOVED_BY_HAND)
        for reason, count in by_hand.dropna().value_counts().items():
            print(f"  removed by hand {count:>3}  {reason}")
        unknown = sorted(set(REMOVED_BY_HAND) - set(chosen["domain"]))
        if unknown:
            print(f"listed for removal but not among the chosen rows: {unknown}")
            return 1
        chosen = chosen[by_hand.isna()].reset_index(drop=True)
        print(f"rows after the reading: {len(chosen):,}")
    print("by alphabet group:", chosen["script"].value_counts().to_dict())
    print("by ending (top 12):", chosen["suffix"].value_counts().head(12).to_dict(), "| endings:", chosen["suffix"].nunique())
    if arguments.review:
        with open(arguments.review, "w", encoding="utf-8", newline="\n") as handle:
            for row in chosen.sort_values(["script", "suffix", "url"], kind="stable").itertuples():
                decoded = ".".join(idn.decode_label(label) for label in strip_www(parse_url(row.url).host).split("."))
                handle.write(f"{row.script:<16}{row.pages:>5}  {decoded}  <{row.domain}>\n")
        print(f"review list written to {arguments.review}")
        return 0

    with open(target, "w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(["url", "label", "category", "note", "provenance"])
        for row in chosen.itertuples():
            note = f"home page of a site named in {row.script.replace('_', ' ')} letters under .{row.suffix}; {row.pages} of its pages in the index block"
            writer.writerow([row.url, "legitimate", row.script, note, f"commoncrawl:{config.HOLDOUT_V12_CRAWL_ID}"])
    from phishguard.integrity import sha256_file

    print(f"{target.name}: {len(chosen):,} rows, SHA-256 {sha256_file(target)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
