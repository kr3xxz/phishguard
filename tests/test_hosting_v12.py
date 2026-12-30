"""Hosting of v1.2: a blog on any Blogspot country domain is user content.

A blog under ``blogspot.<country ending>`` is the same blog as under ``blogspot.com``. v1.1 listed
three of those domains; on others model 1.1 missed 14 phishing URLs of its hold-out, which it read
as ordinary sites. The rule is by name now: a registered domain called ``blogspot``, whatever its
public suffix.
"""

from __future__ import annotations

import pandas as pd
import pytest

from phishguard import config, hosting, reputation
from phishguard.features import extract_features, parse_url, validate_url

BLOGS = [
    ("some-blog.blogspot.cz", "blogspot.cz"),
    ("secure-update-acc.blogspot.com.br", "blogspot.com.br"),
    ("www.some-blog.blogspot.in", "blogspot.in"),
    ("deep.er.blogspot.fr", "blogspot.fr"),
    ("SOME-BLOG.BLOGSPOT.JP", "blogspot.jp"),
    ("some-blog.blogspot.co.nz", "blogspot.co.nz"),
    ("blogspot.mx", "blogspot.mx"),  # the platform's own host, as for blogspot.com
    ("some-blog.blogspot.com", "blogspot.com"),  # unchanged: listed since v1.1
    ("some-blog.blogspot.de", "blogspot.de"),
]


@pytest.mark.parametrize("host, platform", BLOGS)
def test_a_blog_on_any_blogspot_domain_is_user_content(host, platform):
    assert hosting.user_content_platform(host) == platform
    assert hosting.is_user_content(host) is True


@pytest.mark.parametrize(
    "host",
    [
        "blogspot.example.cz",  # a subdomain called blogspot of somebody's own site
        "myblogspot.cz",  # the word inside another name
        "blogspot-news.com.br",
        "blogspotter.in",
        "www.example.cz",
        "some-blog.blogspot.notapublicsuffix",  # no public suffix, no registered domain to speak of
    ],
)
def test_the_word_blogspot_elsewhere_in_a_host_does_not_make_it_a_platform(host):
    assert hosting.user_content_platform(host) is None


def test_a_blogspot_country_blog_is_a_hosting_platform_to_the_model_and_earns_no_popularity():
    listed = reputation.PopularDomains(["blogspot.cz", "example.org"])  # even if the platform's domain is widely used
    values = extract_features("https://secure-update-acc.blogspot.cz/login", listed)
    assert values["is_hosting_platform"] == 1.0
    assert [name for name in values if name.startswith("popular_") and values[name]] == []
    assert values["sign_in_words_unvouched"] >= 1.0  # "login", with nobody to vouch for the address
    plain = extract_features("https://www.example.org/login", listed)
    assert plain["is_hosting_platform"] == 0.0 and plain["popular_main_1k"] == 1.0 and plain["sign_in_words_unvouched"] == 0.0


def test_every_url_of_the_blogspot_set_is_recognised_as_user_content():
    frame = pd.read_csv(config.TARGETED_SETS_V12["blogspot_country"], dtype=str, keep_default_na=False)
    missed = [url for url in frame["url"] if not hosting.is_user_content(parse_url(validate_url(url).url).host)]
    assert len(frame) == 40 and missed == []


def test_the_rule_is_one_documented_name_with_its_main_domain():
    assert config.USER_CONTENT_NAMES == {"blogspot": "blogspot.com"}


# --------------------------------------------------------------------------------------------------
# One blog, many addresses: the model reads the main one
# --------------------------------------------------------------------------------------------------
# some-blog.blogspot.cz is the same blog as some-blog.blogspot.com. With the platform flag alone a
# trial model still missed 13 of the 20 bare blog addresses on country domains: to the n-grams and to
# the ending, "qevradul.blogspot.cz" is a short unknown Czech site. Read under its main name, a blog
# gets one verdict whichever of its addresses is typed.


@pytest.mark.parametrize(
    ("host", "main"),
    [
        ("some-blog.blogspot.cz", "some-blog.blogspot.com"),
        ("some-blog.blogspot.com.br", "some-blog.blogspot.com"),
        ("deep.er.blogspot.fr", "deep.er.blogspot.com"),
        ("www.some-blog.blogspot.in", "www.some-blog.blogspot.com"),
        ("blogspot.mx", "blogspot.com"),
        ("some-blog.blogspot.com", "some-blog.blogspot.com"),
        ("www.example.cz", "www.example.cz"),
        ("blogspot.example.cz", "blogspot.example.cz"),
        ("myblogspot.cz", "myblogspot.cz"),
        ("192.168.1.10", "192.168.1.10"),
        ("", ""),
    ],
)
def test_a_host_is_read_under_the_main_domain_of_its_platform(host, main):
    assert hosting.canonical_host(host) == main


@pytest.mark.parametrize(
    ("country", "main"),
    [
        ("https://qevradul.blogspot.cz/", "https://qevradul.blogspot.com/"),
        ("https://secure-update-acc.blogspot.com.br/login?id=7", "https://secure-update-acc.blogspot.com/login?id=7"),
        ("http://www.some-blog.blogspot.co.nz/2026/11/post.html", "http://www.some-blog.blogspot.com/2026/11/post.html"),
    ],
)
def test_the_model_reads_a_country_address_of_a_blog_exactly_as_its_main_address(country, main):
    assert extract_features(country) == extract_features(main)
    assert extract_features(country)["url_norm"].endswith(extract_features(main)["url_norm"])
    assert extract_features(country)["tld"] == "com"


def test_other_sites_under_a_country_ending_are_read_as_written():
    values = extract_features("https://www.example.cz/blogspot")
    assert (values["url_norm"], values["tld"]) == ("example.cz/blogspot", "cz")
