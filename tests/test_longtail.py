"""Training additions of v1.2: pages of small unknown sites and recent phishing, in the mix of validation."""

from __future__ import annotations

import pandas as pd
import pytest

from phishguard import config, crawlindex, data, holdout, longtail
from phishguard.features import normalise_url, parse_url, split_host

RESERVED = {"old.com", "seen.org"}  # a split, a hold-out, a targeted set ... uses them
LISTED_AS_PHISHING = {f"evil{n}.top" for n in range(30)} | {"flood.xyz", "stale.top"}
MIX = holdout.Mix(phishing=0.4, phishing_bare=0.5, legitimate_bare=0.75, legitimate_deep_news=0.5)


def _crawl_pages() -> pd.DataFrame:
    rows = []
    for n in range(40):
        rows.append((f"https://www.site{n}.org/", "root", 10))
        rows.append((f"https://blog.site{n}.org/", "root", 10))
    for n in range(10):
        rows.append((f"https://thin{n}.org/", "root", 2))
    for n in range(30):
        rows.append((f"https://shop{n}.net/item/{n}?colour=red", "deep", 30))
        rows.append((f"https://shop{n}.net/about", "deep", 30))
    rows += [
        ("https://old.com/", "root", 50),  # reserved
        ("https://seen.org/contact", "deep", 50),  # reserved
        ("https://stale.top/", "root", 50),  # a phishing file lists the domain
        ("https://evil3.top/about", "deep", 50),
        ("https://someone.github.io/", "root", 50),  # anyone can publish there
        ("https://site0.org/team", "deep", 10),  # a deep page of a site whose home page is taken
    ]
    return pd.DataFrame(rows, columns=["url", "kind", "domain_pages"])


def _phishing_urls() -> list[str]:
    urls = []
    for n in range(30):
        urls += [f"http://evil{n}.top/", f"http://evil{n}.top/login.php", f"http://evil{n}.top/verify?id={n}"]
    urls += [f"http://flood.xyz/page{n}" for n in range(10)]
    return urls + ["http://old.com/login", "http://www.seen.org/", "not a url"]


IDN_NAMES = (
    ["xn--mller-kva", "xn--bcker-gra", "xn--strae-oqa", "xn--kse-qla", "xn--grn-hoa"]  # accented Latin
    + ["xn--80aswg", "xn--e1afmkfd", "xn--d1acufc", "xn--c1ajzf", "xn--80afru"]  # Cyrillic
)
IDN_ENDINGS = ["de", "at", "ch", "com", "net", "org", "xn--p1ai", "se", "dk", "fi"]


def _idn_pages() -> pd.DataFrame:
    rows = [(f"https://{name}.{ending}/", "root", 6) for ending in IDN_ENDINGS for name in IDN_NAMES[:4]]  # 40 home pages
    rows += [
        ("https://xn--pypal-4ve.com/", "root", 9),  # Latin with one Cyrillic letter: reads as a brand
        ("https://xn--80ak6aa92e.com/", "root", 9),  # Cyrillic letters that read "apple"
        ("https://xn--slon-53d.com/", "root", 9),  # "salon" with a Cyrillic a: no brand, but one label in two alphabets
        ("https://xn--grn-hoa.de/angebote", "deep", 9),  # not a home page
        ("https://shop.xn--kse-qla.de/", "root", 9),  # home page of a subdomain, not of the site
        ("https://xn--mller-kva.old.com/", "root", 9),  # the site itself is plain, and reserved
    ]
    return pd.DataFrame(rows, columns=["url", "kind", "domain_pages"])


def _select(**overrides):
    arguments = dict(
        crawl_pages=_crawl_pages(), idn_pages=_idn_pages(), phishing_urls=_phishing_urls(), reserved_domains=RESERVED,
        phishing_domains=LISTED_AS_PHISHING, mix=MIX, min_pages=5, seed=42,
    )
    arguments.update(overrides)
    return longtail.select_additions(**arguments)


def _deep(frame: pd.DataFrame) -> pd.Series:
    return frame["url"].map(lambda url: data._is_deep(parse_url(url)))


def test_additions_hold_both_classes_in_the_mix_of_validation():
    frame, stats = _select()
    assert list(frame.columns) == ["url", "label", "source", "domain"]
    deep, phishing = _deep(frame), frame["label"] == 1
    # 40 sites with enough pages -> 40 home pages; a quarter of the legitimate rows are deep (13);
    # 40% of all rows are phishing (35), half of them bare
    assert (int((~phishing & ~deep).sum()), int((~phishing & deep).sum())) == (40, 13)
    assert (int((phishing & ~deep).sum()), int((phishing & deep).sum())) == (18, 17)
    assert frame.groupby("source").size().to_dict() == {"longtail_crawl": 53, "longtail_phishing": 35}
    assert stats["rows"] == len(frame) == 88 and stats["legitimate_home_pages"] == 40


def test_no_addition_sits_on_a_reserved_domain():
    frame, _ = _select(min_pages=1)
    assert not set(frame["domain"]) & RESERVED


def test_no_legitimate_addition_sits_where_phishing_was_listed_or_where_anyone_can_publish():
    frame, _ = _select(min_pages=1)
    legitimate = set(frame.loc[frame["label"] == 0, "domain"])
    assert not legitimate & LISTED_AS_PHISHING and "github.io" not in legitimate


def test_home_pages_follow_the_rule_of_the_hold_outs():
    frame, _ = _select()
    homes = frame[(frame["label"] == 0) & ~_deep(frame)]
    assert homes["domain"].is_unique and not any(domain.startswith("thin") for domain in homes["domain"])
    assert all(url.startswith("https://www.site") for url in homes["url"])  # the main host, not blog.<site>


def test_a_lower_floor_lets_smaller_sites_in():
    frame, stats = _select(min_pages=2)
    homes = frame[(frame["label"] == 0) & ~_deep(frame)]
    assert len(homes) == 50 == stats["legitimate_home_pages"] and sum(domain.startswith("thin") for domain in homes["domain"]) == 10


def test_deep_pages_come_one_per_site_from_sites_without_a_home_page_in_the_set():
    frame, _ = _select()
    deep_rows = frame[(frame["label"] == 0) & _deep(frame)]
    assert deep_rows["domain"].is_unique and all(domain.startswith("shop") for domain in deep_rows["domain"])


def test_phishing_is_capped_per_site():
    frame, _ = _select(min_pages=1)
    phishing = frame[frame["label"] == 1]
    assert phishing["domain"].value_counts().max() <= config.HOLDOUT_PHISHING_PER_SITE


def test_the_set_shrinks_evenly_when_a_pool_is_too_small():
    few = [f"http://evil{n}.top/" for n in range(6)] + [f"http://evil{n}.top/login.php" for n in range(6)]  # 6 bare, 6 deep
    frame, stats = _select(phishing_urls=few)
    deep, phishing = _deep(frame), frame["label"] == 1
    # 13 home pages are the most that 6 bare phishing URLs can stand next to: 13 + 4 legitimate rows
    # want 11 phishing rows, 6 of them bare; a 14th home page would want a 7th
    assert (int((~phishing & ~deep).sum()), int((~phishing & deep).sum())) == (13, 4)
    assert (int((phishing & ~deep).sum()), int((phishing & deep).sum())) == (6, 5)
    assert stats["legitimate_home_pages"] == 13 and stats["limited_by"] == "phishing_bare"


def test_a_cap_on_the_home_pages_keeps_the_mix():
    frame, stats = _select(max_home_pages=12)
    deep, phishing = _deep(frame), frame["label"] == 1
    assert (int((~phishing & ~deep).sum()), int((~phishing & deep).sum())) == (12, 4)
    assert int(phishing.sum()) == 11 and stats["legitimate_home_pages"] == 12


def test_internationalised_names_are_topped_up_until_both_classes_have_as_many():
    frame, stats = _select(idn_phishing_known=12, idn_legitimate_known=1)
    added = frame[frame["source"] == "longtail_idn"]
    assert len(added) == 11 == stats["internationalised"]["added"] and set(added["label"]) == {0}
    assert all(crawlindex.is_idn_site(parse_url(url).host) for url in added["url"])
    endings = added["url"].map(lambda url: split_host(parse_url(url).host)[2]).value_counts()
    assert endings.max() <= 2  # no ending gives more than an eighth of the top-up (rounded up)
    assert stats["internationalised"] == {"phishing_before": 12, "legitimate_before": 1, "phishing_in_the_additions": 0,
                                          "legitimate_in_the_additions": 0, "added": 11, "available": 40}


def test_no_top_up_when_the_classes_are_level():
    frame, stats = _select(idn_phishing_known=3, idn_legitimate_known=3)
    assert "longtail_idn" not in set(frame["source"]) and stats["internationalised"]["added"] == 0


def test_a_look_alike_is_never_added_as_a_legitimate_internationalised_name():
    frame, stats = _select(idn_phishing_known=500)  # more wanted than the pool has: everything eligible is taken
    added = set(frame.loc[frame["source"] == "longtail_idn", "domain"])
    assert len(added) == 40 == stats["internationalised"]["added"]
    assert not added & {"xn--pypal-4ve.com", "xn--80ak6aa92e.com", "xn--slon-53d.com", "old.com"}
    assert all(parse_url(url).path in ("", "/") for url in frame.loc[frame["source"] == "longtail_idn", "url"])
    assert not any(parse_url(url).host.startswith("shop.") for url in frame.loc[frame["source"] == "longtail_idn", "url"])


def test_the_selection_is_reproducible_and_independent_of_input_order():
    first, _ = _select(idn_phishing_known=8)
    again, _ = _select(idn_phishing_known=8)
    shuffled, _ = _select(
        idn_phishing_known=8, crawl_pages=_crawl_pages().iloc[::-1].reset_index(drop=True),
        idn_pages=_idn_pages().iloc[::-1].reset_index(drop=True), phishing_urls=list(reversed(_phishing_urls())),
    )
    other_seed, _ = _select(idn_phishing_known=8, seed=7)
    pd.testing.assert_frame_equal(first, again)
    pd.testing.assert_frame_equal(first, shuffled)
    assert first["url"].tolist() != other_seed["url"].tolist()


def test_no_url_is_added_twice_after_normalisation():
    frame, _ = _select(min_pages=1, idn_phishing_known=30)
    assert not frame["url"].map(normalise_url).duplicated().any()


# --------------------------------------------------------------------------------------------------
# home pages on other hosts of the chosen sites
# --------------------------------------------------------------------------------------------------


def _pages_with_other_hosts() -> pd.DataFrame:
    """The crawl pool (every site has ``blog.<site>``) with more hosts of one site and what may not count."""
    extra = [(f"https://{name}.site0.org/", "root", 10) for name in ("forum", "mail", "shop", "wiki")]  # with blog.: five hosts
    extra += [
        ("http://blog.site1.org/", "root", 10),  # the same host as https://blog.site1.org/
        ("https://site2.org/", "root", 10),  # the main host again, written without www.
        ("https://blog.thin0.org/", "root", 2),  # a site below the floor
        ("https://other.github.io/", "root", 50),  # anyone can publish there
        ("https://blog.stale.top/", "root", 50),  # a phishing file lists the domain
        ("https://blog.old.com/", "root", 50),  # reserved
    ]
    return pd.concat([_crawl_pages(), pd.DataFrame(extra, columns=["url", "kind", "domain_pages"])], ignore_index=True)


def test_without_the_option_no_other_host_of_a_site_is_added():
    frame, stats = _select(crawl_pages=_pages_with_other_hosts())
    assert "longtail_subdomain" not in set(frame["source"])
    assert stats["subdomain_pages"] == {"per_site": 0, "available": 0, "added": 0}


def test_other_hosts_of_a_chosen_site_add_home_pages_up_to_a_cap():
    frame, stats = _select(crawl_pages=_pages_with_other_hosts(), subdomain_pages_per_site=3)
    extra = frame[frame["source"] == "longtail_subdomain"]
    # each of the 40 sites has blog.<site>; site0 has five such hosts, of which three may come
    assert extra["domain"].value_counts().to_dict() == {"site0.org": 3, **{f"site{n}.org": 1 for n in range(1, 40)}}
    assert set(extra["label"]) == {0} and not _deep(extra).any()
    hosts = [parse_url(url).host for url in extra["url"]]
    assert len(set(hosts)) == len(hosts)  # one page per host: blog.site1.org is not there twice
    assert all(host.count(".") == 2 and not host.startswith("www.") for host in hosts)  # never the main host again
    assert stats["subdomain_pages"] == {"per_site": 3, "available": 44, "added": 42}
    assert stats["by_source"]["longtail_subdomain"] == 42 and stats["rows"] == len(frame)
    # the pages come on top: nothing else moves
    plain, _ = _select(crawl_pages=_pages_with_other_hosts())
    pd.testing.assert_frame_equal(frame[frame["source"] != "longtail_subdomain"].reset_index(drop=True), plain)
    # and the choice does not depend on the order of the input
    again, _ = _select(crawl_pages=_pages_with_other_hosts().iloc[::-1].reset_index(drop=True), subdomain_pages_per_site=3)
    pd.testing.assert_frame_equal(frame, again)


def test_other_hosts_come_only_from_sites_whose_home_page_was_chosen():
    frame, _ = _select(crawl_pages=_pages_with_other_hosts(), subdomain_pages_per_site=3, max_home_pages=12)
    homes = frame[(frame["source"] == "longtail_crawl") & ~_deep(frame)]
    extra = frame[frame["source"] == "longtail_subdomain"]
    assert len(homes) == 12 and set(extra["domain"]) == set(homes["domain"])
    assert len(extra) == 12 + 2 * ("site0.org" in set(homes["domain"]))


def test_other_hosts_never_come_from_reserved_listed_or_open_sites_and_respect_the_floor():
    frame, _ = _select(crawl_pages=_pages_with_other_hosts(), subdomain_pages_per_site=3, min_pages=1)
    extra = set(frame.loc[frame["source"] == "longtail_subdomain", "domain"])
    assert not extra & {"old.com", "stale.top", "github.io"}
    assert "thin0.org" in extra  # only the floor of five pages kept it out above


def test_other_hosts_of_an_internationalised_site_count_towards_the_level():
    more = pd.DataFrame(
        [("https://www.xn--bcker-gra.de/", "root", 10), ("https://shop.xn--bcker-gra.de/", "root", 10)],
        columns=["url", "kind", "domain_pages"],
    )
    pages = pd.concat([_crawl_pages(), more], ignore_index=True)
    _, stats = _select(crawl_pages=pages, subdomain_pages_per_site=3, idn_phishing_known=12, idn_legitimate_known=1)
    # the home page and the shop of the site are both legitimate rows on an internationalised site:
    # 12 phishing against 1 + 2 legitimate leaves 9 to add
    assert stats["internationalised"]["legitimate_in_the_additions"] == 2 and stats["internationalised"]["added"] == 9
