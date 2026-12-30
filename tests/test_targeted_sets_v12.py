"""The two targeted sets that v1.2 adds, frozen before any model change (docs/PROGRESS.md, v1.2 Phase A).

``blogspot_country.csv``: invented phishing-style URLs on Blogspot's country domains, which neither
the public suffix list nor the hosting list of v1.1 knows. ``legit_idn.csv``: real home pages whose
registered domain is an internationalised name, taken from the October crawl.
"""

from __future__ import annotations

import pandas as pd
import pytest

from phishguard import config, crawlindex, data
from phishguard.features import normalise_url, parse_url, split_host, validate_url
from phishguard.integrity import sha256_file


def _rows(name: str) -> pd.DataFrame:
    return pd.read_csv(config.TARGETED_SETS_V12[name], dtype=str, keep_default_na=False, na_filter=False, encoding="utf-8")


@pytest.mark.parametrize("name", ["blogspot_country", "legit_idn"])
def test_every_url_can_be_analysed_and_none_is_repeated(name):
    urls = _rows(name)["url"].tolist()
    checks = [validate_url(url) for url in urls]
    assert all(check.ok for check in checks)
    assert len({normalise_url(check.url) for check in checks}) == len(urls)


@pytest.mark.parametrize("name", ["blogspot_country", "legit_idn"])
def test_set_is_frozen(name):
    assert sha256_file(config.TARGETED_SETS_V12[name]) == config.TARGETED_V12_SHA256[name]


# --------------------------------------------------------------------------------------------------
# Blogspot country domains
# --------------------------------------------------------------------------------------------------


def test_blogspot_set_is_phishing_on_many_country_domains_that_v11_did_not_know():
    rows = _rows("blogspot_country")
    assert len(rows) >= 30 and set(rows["label"]) == {"phishing"} and rows["note"].str.len().min() > 0
    endings = set()
    for url in rows["url"]:
        subdomain, domain, suffix = split_host(parse_url(url).host)
        assert domain == "blogspot" and subdomain and "." not in subdomain, url  # one blog name under blogspot.<ending>
        assert suffix not in {"com", "co.uk", "de"}, url  # these three were recognised before v1.2
        endings.add(suffix)
    assert len(endings) >= 25


def test_about_half_of_the_blogspot_set_is_a_bare_blog_address():
    # the misses of the v1.1 hold-out were bare hosts: nothing after the name gives them away
    rows = _rows("blogspot_country")
    bare = sum(not data._is_deep(parse_url(url)) for url in rows["url"])
    assert 0.4 <= bare / len(rows) <= 0.6


# --------------------------------------------------------------------------------------------------
# legitimate internationalised names
# --------------------------------------------------------------------------------------------------


def test_idn_set_is_legitimate_home_pages_of_internationalised_sites_with_their_origin():
    rows = _rows("legit_idn")
    assert len(rows) >= 100 and set(rows["label"]) == {"legitimate"}
    assert list(rows.columns) == ["url", "label", "category", "note", "provenance"]
    assert set(rows["provenance"]) == {f"commoncrawl:{config.HOLDOUT_V12_CRAWL_ID}"}
    for url in rows["url"]:
        parsed = parse_url(url)
        assert crawlindex.is_idn_site(parsed.host), url
        assert not data._is_deep(parsed), url  # home pages only


def test_idn_set_is_spread_over_scripts_and_endings_with_one_page_per_registered_domain():
    rows = _rows("legit_idn")
    by_script = rows["category"].value_counts()
    assert len(by_script) >= 4 and by_script.max() <= 0.5 * len(rows)  # no script is more than half of the set
    domains = [".".join(part for part in split_host(parse_url(url).host)[1:] if part) for url in rows["url"]]
    assert len(set(domains)) == len(rows)
    endings = pd.Series([split_host(parse_url(url).host)[2] for url in rows["url"]]).value_counts()
    assert len(endings) >= 15 and endings.max() <= 0.25 * len(rows)


needs_real_data = pytest.mark.skipif(not (config.PROCESSED_DIR / "test.csv").is_file(), reason="run `phishguard data` first")


@needs_real_data
def test_real_idn_set_shares_no_registered_domain_with_a_split_or_a_hold_out():
    from phishguard import holdout
    from phishguard.features import host_registered_domain

    domains = {host_registered_domain(parse_url(url).host) for url in _rows("legit_idn")["url"]}
    for name in config.SPLIT_NAMES:
        assert not domains & set(data.load_split(name)["domain"]), name
    assert not domains & set(holdout.load_holdout()["domain"])
