"""Endings that are sold as domain names are read as endings, not as platforms (v1.5, decision D-117).

``firm.uk.com`` was bought like ``firm.co.uk``. Up to v1.4 the reading was "a page on the platform uk.com",
because the public suffix list keeps both kinds in one section, and half of the ordinary sites there were
called High (D-116). The tables stay grouped by the registered domain of the ICANN section, so no split moves.
"""

from __future__ import annotations

import pytest

from phishguard import config, features, hosting, reputation

POPULAR = reputation.PopularDomains(["uk.com", "wikipedia.org", "com.ru"])


def values(url: str) -> dict:
    return features.extract_features(url, POPULAR)


@pytest.mark.parametrize("host", ["firm.uk.com", "firm.us.com", "firm.co.com", "firm.spb.ru", "shop.firm.gb.net"])
def test_a_name_under_a_sold_ending_is_a_site_and_not_a_page_on_a_platform(host):
    assert hosting.user_content_platform(host) is None and hosting.tenant_labels(host) == ""
    row = values(f"https://{host}/")
    assert row["is_hosting_platform"] == 0 and features.TENANT_MASK not in row["url_norm"]
    assert row["tld"] == ".".join(host.split(".")[-2:])


def test_the_bought_name_is_the_domain_and_only_what_stands_before_it_is_a_subdomain():
    plain, deeper = values("https://firm.uk.com/"), values("https://shop.firm.uk.com/")
    assert plain["domain_length"] == deeper["domain_length"] == len("firm")
    assert plain["n_subdomains"] == 0 and deeper["n_subdomains"] == 1
    assert plain["url_norm"] == "firm.uk.com"


def test_the_ending_itself_is_an_ordinary_site():
    row = values("https://uk.com/")
    assert row["tld"] == "com" and row["domain_length"] == 2 and row["popular_main_1k"] == 1


@pytest.mark.parametrize("url", ["https://firm.uk.com/", "https://login.uk.com/", "https://shop.firm.com.ru/"])
def test_the_popularity_of_the_ending_is_not_lent_to_the_names_under_it(url):
    row = values(url)
    assert all(row[name] == 0 for name in features.POPULARITY_FEATURES)
    found = reputation.vouch(features.parse_url(url), POPULAR)
    assert found.credit is None and found.domain == features.site_domain(features.parse_url(url).host)


@pytest.mark.parametrize("url", ["https://paypal.uk.com/", "https://apple.us.com/", "https://login.paypal.com.de/", "https://paypal.firm.uk.com/"])
def test_a_brand_name_under_a_sold_ending_is_not_the_brand(url):
    row = values(url)
    assert max(row["brand_in_domain"], row["brand_in_subdomain"]) == 1


def test_a_look_alike_under_a_sold_ending_is_found():
    assert features.host_spelling("https://paypa1.uk.com/", POPULAR).name == "paypal"


def test_platforms_and_giveaways_are_read_as_before():
    for host in ("some-app.workers.dev", "someone.github.io", "someone.eu.org", "someone.pp.ua"):
        assert values(f"https://{host}/")["is_hosting_platform"] == 1, host


def test_tables_are_still_grouped_by_the_registered_domain():
    assert features.registered_domain("https://firm.uk.com/") == "uk.com"
    assert features.site_domain("shop.firm.uk.com") == "firm.uk.com" and features.site_domain("shop.firm.co.uk") == "firm.co.uk"
    assert features.site_domain("uk.com") == "uk.com" and features.site_domain("192.0.2.1") == "192.0.2.1"


def test_every_sold_ending_is_in_the_private_section_of_the_suffix_list():
    for ending in config.SOLD_ENDINGS:
        found = features._EXTRACT(f"name.{ending}", include_psl_private_domains=True)
        assert found.is_private and found.suffix == ending
