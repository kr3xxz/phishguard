"""Reputation of v1.2: a name in another alphabet is looked up like any other name.

v1.1 never counted the popularity of a host with punycode or non-ASCII letters and gave the reason
"look-alike characters". A look-alike is a registered domain of its own (``xn--pypal-4ve.com`` is
not ``paypal.com``), so it is simply not on the list; and when it imitates a brand, the brand
features say so and that cancels any credit. What the old rule added was that a widely used site
with a name in its own alphabet could never be recognised. Since v1.2 such a host is looked up by
its wire spelling, in whichever spelling it arrives.
"""

from __future__ import annotations

import pytest

from phishguard import reputation
from phishguard.features import parse_url

POPULAR = reputation.PopularDomains(["google.com", "xn--80aswg.xn--p1ai", "xn--mller-kva.de", "xn--pypal-4ve.com", "github.io"])


def vouch(url: str, **options):
    return reputation.vouch(parse_url(url), POPULAR, **options)


@pytest.mark.parametrize(
    "url",
    ["https://xn--80aswg.xn--p1ai/", "https://сайт.рф/", "https://www.сайт.рф/vhod", "https://login.xn--mller-kva.de/", "https://MÜLLER.de/"],
)
def test_a_widely_used_site_with_a_name_in_its_own_alphabet_is_vouched_for_in_either_spelling(url):
    result = vouch(url)
    assert result.tier == "1k" and result.kind == "main" and result.reason is None
    assert result.domain in ("xn--80aswg.xn--p1ai", "xn--mller-kva.de")  # the lookup key is the wire spelling


def test_another_subdomain_of_such_a_site_earns_no_credit_like_on_any_other_site():
    result = vouch("https://kunden.xn--mller-kva.de/")
    assert result.kind == "sub" and result.credit is None and result.tier == "1k"


def test_a_name_in_another_alphabet_that_is_not_on_the_list_is_just_not_popular():
    for url in ("https://xn--e1afmkfd.xn--p1ai/", "https://пример.рф/", "https://xn--bcher-kva.example/"):
        result = vouch(url)
        assert result.tier is None and result.reason == "not popular"


def test_a_brand_in_look_alike_letters_earns_no_credit_even_on_a_listed_domain():
    # the brand features see "paypal" through the Cyrillic letter; the caller passes that on
    result = vouch("https://xn--pypal-4ve.com/signin", brand_mismatch=True)
    assert result.tier is None and result.reason == "brand name on a foreign domain"
    assert result.rank == 4  # known, and not counted


def test_an_address_carried_inside_a_url_is_looked_up_the_same_way():
    assert vouch("https://www.google.com/url?q=https://сайт.рф/").tier == "1k"
    assert vouch("https://www.google.com/url?q=https://xn--80aswg.xn--p1ai/").tier == "1k"
    assert vouch("https://www.google.com/url?q=https://пример.рф/").reason == "leads to another site"


def test_user_content_and_ip_addresses_keep_their_reasons():
    assert vouch("https://сайт.github.io/").reason == "user content"
    assert vouch("http://192.168.1.10/").reason == "IP address"
