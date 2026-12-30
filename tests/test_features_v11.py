"""Features added or changed in v1.1: popularity tiers, unvouched sign-in words, the hosting flag
through the user-content list, typosquats, and a few more sign-in words and brands."""

from __future__ import annotations

import pytest

from phishguard import features, reputation

POPULAR = reputation.PopularDomains(
    ["google.com", "paypal.com", "github.com", "microsoft.com", "apple.com", "live.com", "weebly.com", "github.io",
     "wikipedia.org", "telegraf.com", "bit.ly"]
    + [f"filler{n}.com" for n in range(989)]  # ranks 12 to 1,000
    + ["midsize.com"]  # rank 1,001
    + [f"more{n}.org" for n in range(8_999)]  # up to rank 10,000
    + ["smallbank.com"]  # rank 10,001
)
TIERS = [f"popular_main_{tier}" for tier in ("1k", "10k", "100k")]


def f(url: str, popular=POPULAR) -> dict:
    return features.extract_features(url, popular)


def fired(values: dict) -> list[str]:
    return [name for name in TIERS if values[name] == 1.0]


# --------------------------------------------------------------------------------------------------
# popularity tiers and sign-in words that nobody vouches for
# --------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "url, tier",
    [
        ("https://github.com/login", "popular_main_1k"),
        ("https://accounts.google.com/signin", "popular_main_1k"),
        ("https://www.paypal.com/signin", "popular_main_1k"),
        ("https://www.midsize.com/", "popular_main_10k"),
        ("https://login.midsize.com/", "popular_main_10k"),  # a sign-in host counts like the main host
        ("https://www.smallbank.com/online/login", "popular_main_100k"),
    ],
)
def test_exactly_one_popularity_tier_fires_for_a_vouched_url(url, tier):
    values = f(url)
    assert fired(values) == [tier]
    assert values["sign_in_words_unvouched"] == 0.0


@pytest.mark.parametrize(
    "url",
    ["https://dashboard.midsize.com/login", "https://portal.smallbank.com/", "https://victim-update.midsize.com/account/signin",
     "https://en.wikipedia.org/wiki/Login"],
)
def test_any_other_subdomain_of_a_popular_domain_earns_no_tier_and_its_sign_in_words_are_not_held_against_it(url):
    # it may be the site's own, or a tenant of a platform that the hosting list does not know
    values = f(url)
    assert fired(values) == []
    assert values["sign_in_words_unvouched"] == 0.0


@pytest.mark.parametrize(
    "url, words",
    [
        ("https://paypa1.com/login", 1),
        ("http://paypal.com.secure-login.xyz/signin", 3),  # secure, login in the host; signin in the path
        ("https://random-verify-acc.github.io/paypal/login", 2),  # verify in the host, login in the path
        ("http://192.168.1.10/paypal/login.php", 1),
        ("https://unknown-shop.example/account/login", 2),
        ("https://www.google.com/url?q=https://evil-site.xyz/login", 1),
        ("https://paypal.midsize.com/login", 1),  # a brand on a foreign domain cancels the credit
    ],
)
def test_no_tier_fires_and_sign_in_words_count_in_full_when_nothing_vouches(url, words):
    values = f(url)
    assert fired(values) == []
    assert values["sign_in_words_unvouched"] == float(words)
    assert values["n_suspicious_words_host"] + values["n_suspicious_words_path"] == float(words)


def test_a_vouched_url_keeps_its_plain_word_counts():
    values = f("https://github.com/login")
    assert values["n_suspicious_words_path"] == 1.0 and values["sign_in_words_unvouched"] == 0.0


def test_without_a_list_no_url_is_vouched_for():
    values = f("https://github.com/login", popular=None)
    assert fired(values) == [] and values["sign_in_words_unvouched"] == 1.0
    assert features.extract_features("https://github.com/login") == values  # the list is optional


def test_feature_table_takes_the_list_as_an_argument():
    urls = ["https://github.com/login", "https://paypa1.com/login"]
    frame = features.build_feature_frame(urls, POPULAR)
    assert frame["popular_main_1k"].tolist() == [1.0, 0.0]
    assert frame["sign_in_words_unvouched"].tolist() == [0.0, 1.0]
    assert features.build_feature_frame(urls)["popular_main_1k"].tolist() == [0.0, 0.0]
    assert set(TIERS + ["sign_in_words_unvouched", "brand_typo"]) <= set(features.FEATURE_NAMES)


# --------------------------------------------------------------------------------------------------
# hosting flag
# --------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "https://random-verify-acc.github.io/paypal/login",
        "https://sites.google.com/view/account-verify-88231/home",
        "https://docs.google.com/forms/d/e/1FAIpQLSdX9k2m/viewform",
        "https://secure-mail-update.weebly.com/",
        "https://someone.000webhostapp.com/login.php",
        "https://tenant-my.sharepoint.com/personal/x",
    ],
)
def test_hosting_flag_covers_the_user_content_list(url):
    assert f(url)["is_hosting_platform"] == 1.0


def test_a_link_shortener_is_reported_as_a_shortener_only():
    values = f("https://bit.ly/3xVerifyAcct")  # one fact, one feature; bit.ly is popular and still not vouched for
    assert (values["is_shortener"], values["is_hosting_platform"]) == (1.0, 0.0)
    assert fired(values) == []


@pytest.mark.parametrize(
    "url",
    ["https://accounts.google.com/signin", "https://www.google.com/", "https://github.com/login",
     "https://www.tax.service.gov.uk/login", "https://example.com/", "http://192.0.2.7/"],
)
def test_hosting_flag_stays_off_for_official_hosts(url):
    assert f(url)["is_hosting_platform"] == 0.0


# --------------------------------------------------------------------------------------------------
# typosquats and look-alike spellings
# --------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "https://gooogle.com/accounts/signin",  # one letter too many
        "https://www.githuub.com/login",
        "https://www.linkedln.com/checkpoint/lg/login",  # one letter replaced
        "https://twltter.com/login",
        "https://whatsaap.com/verify",
        "https://bankofamerlca.com/login/sign-in",
        "https://micorsoft.com/login",  # two neighbours swapped
        "https://faceboook-login.com/",  # typosquat as one word of the name
        "https://chasse.com/logon",  # doubled letter in a short brand
        "https://ebaay.com/signin",
        "http://adobee.com/account/sign-in",
        "https://appple.com/id",
    ],
)
def test_a_name_one_edit_away_from_a_brand_is_a_typosquat(url):
    assert f(url)["brand_typo"] == 1.0


@pytest.mark.parametrize(
    "url",
    [
        "https://www.paypal.com/signin",  # the brand itself
        "https://www.google.com/",
        "https://github.com/login",
        "https://finance-watch.org/",  # ordinary words that sit one edit from a brand
        "https://clever-cloud.com/",
        "https://applied-acoustics.com/",
        "https://apply.com/",  # short brands: only a doubled letter counts
        "https://chaser.com/",
        "https://steal.com/",
        "https://www.example.com/gooogle/login",  # only the host name is read, never the path
        "http://192.0.2.7/gooogle",
        "https://teams.example.com/",  # subdomain words next to short brands (steam)
        "https://mail.example.com/",
        "https://unrelated-name.com/",
    ],
)
def test_ordinary_names_are_not_typosquats(url):
    assert f(url)["brand_typo"] == 0.0


def test_a_popular_domain_is_never_called_a_typosquat():
    assert f("https://telegraf.com/")["brand_typo"] == 0.0  # in the list: a site in its own right
    assert f("https://telegraf.com/", popular=None)["brand_typo"] == 1.0  # one edit away from telegram


@pytest.mark.parametrize(
    "url",
    ["http://rnicrosoft.com/account/signin", "http://arnazon.com/ap/signin", "http://steampovvered.com/login",
     "https://paypa1.com/login", "https://www.g00gle-accounts.com/signin"],
)
def test_letter_pairs_and_digits_that_imitate_letters_are_read_as_the_brand(url):
    values = f(url)
    assert values["brand_in_domain"] == 1.0
    assert fired(values) == []


def test_typosquats_get_no_popularity_credit_even_on_a_popular_parent():
    squat = f("https://gooogle.midsize.com/login")  # a typosquat as subdomain of a popular site
    assert squat["brand_typo"] == 1.0 and fired(squat) == [] and squat["sign_in_words_unvouched"] == 1.0
    look_alike = f("https://paypa1.midsize.com/login")  # brand look-alike in the subdomain
    assert fired(look_alike) == [] and look_alike["sign_in_words_unvouched"] == 1.0
    assert f("https://dashboard.midsize.com/login")["sign_in_words_unvouched"] == 0.0  # an ordinary subdomain


# --------------------------------------------------------------------------------------------------
# more sign-in words, more brands
# --------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "url, words",
    [("https://chasse.com/logon", 1), ("https://example.com/signon", 1), ("https://example.com/sign-in", 1),
     ("https://example.com/log-in", 1), ("https://example.com/account/sign-in", 2)],
)
def test_four_more_sign_in_words_are_counted(url, words):
    assert f(url)["n_suspicious_words_path"] == float(words)


@pytest.mark.parametrize("brand", ["github", "gitlab", "shopify", "salesforce", "airbnb", "revolut", "venmo"])
def test_brands_added_in_v11_are_recognised_on_foreign_domains(brand):
    assert f(f"https://{brand}.account-check.top/login")["brand_in_subdomain"] == 1.0
    assert f(f"https://www.{brand}.com/login")["brand_in_domain"] == 0.0


def test_new_features_have_specs_and_stay_numeric():
    for name in TIERS + ["sign_in_words_unvouched", "brand_typo"]:
        spec = features.SPEC_BY_NAME[name]
        assert spec.description and spec.high and spec.topic
    assert len(features.FEATURE_NAMES) == 50
    assert features.POPULARITY_FEATURES == tuple(TIERS)
    values = f("https://github.com/login")
    assert all(isinstance(values[name], float) for name in features.FEATURE_NAMES)
