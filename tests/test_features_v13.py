"""Feature values that v1.3 changes: tenant names, look-alikes without a brand list, two corrections.

* On a user-content platform the labels that a tenant chose are not part of the text that the
  n-grams read (``some-blog.blogspot.com`` is read as ``*.blogspot.com``): a tenant's name must not
  be read as the name of a site. Counts and tell-tale words of the name still count.
* A name that mixes alphabets in one label, and a name that reads as the name of a widely used site
  once look-alike letters, digits and letter pairs are undone, fire the look-alike features that the
  model already has (``brand_in_domain``, ``brand_in_subdomain``). No brand list is needed for it.
* ``brand_typo`` is the fact "a look-alike spelling of a well-known name" and has three ways to
  fire: a word in plain letters one typing error away from a brand (v1.1), a word that reads as a
  brand or as a widely used name once look-alike characters are undone, and a label that mixes
  alphabets. ``features.host_spelling`` says which, so that a brand written with a foreign letter is
  never called "one typing error away" (the sentence was untrue in v1.2; the evidence was not).
* The longest word of a name counts the marks that belong to its letters (Thai, Indic scripts).
"""

from __future__ import annotations

import pytest

from phishguard import features, hosting, idn, reputation
from phishguard.features import extract_features, normalise_url

POPULAR = reputation.PopularDomains(
    ["wikipedia.org", "booking.com", "walmart.com", "zalando.de", "societe.com", "zoom.us", "b00kings.com", "example.com"]
)


def _norm(url: str) -> str:
    return extract_features(url)["url_norm"]


# --------------------------------------------------------------------------------------------------
# tenant names are not read by the n-grams
# --------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("https://some-blog.blogspot.com/", "*.blogspot.com"),
        ("https://some-blog.blogspot.cz/login", "*.blogspot.com/login"),  # read under the platform's main domain (v1.2)
        ("https://user.github.io/repo/index.html", "*.github.io/repo/index.html"),
        ("https://a.b.pages.dev/x?y=1", "*.pages.dev/x?y=1"),  # every label that the tenant chose, as one mark
        ("https://www.some-blog.blogspot.com/", "*.blogspot.com"),
        ("https://xn--mller-kva.blogspot.com/", "*.blogspot.com"),
        ("https://user@some-blog.blogspot.com:8080/x", "user@*.blogspot.com:8080/x"),
        ("https://bucket-7.s3.us-east-2.amazonaws.com/a.html", "*.s3.us-east-2.amazonaws.com/a.html"),
    ],
)
def test_the_labels_a_tenant_chose_are_replaced_by_one_mark_in_the_text_the_model_reads(url, expected):
    assert _norm(url) == expected


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("https://sites.google.com/view/some-page", "sites.google.com/view/some-page"),  # the tenant is in the path
        ("https://bit.ly/3abcde", "bit.ly/3abcde"),
        ("https://blogspot.com/", "blogspot.com"),  # the platform's own page
        ("https://www.example.org/", "example.org"),
        ("https://shop.example.org/cart", "shop.example.org/cart"),  # a subdomain of an ordinary site is not a tenant
        ("http://198.51.100.7/login.php", "198.51.100.7/login.php"),
    ],
)
def test_a_host_without_a_tenant_label_is_read_as_before(url, expected):
    assert _norm(url) == expected


def test_two_tenants_of_one_platform_are_one_text_and_their_names_still_count():
    plain, telltale = extract_features("https://qevradul.blogspot.com/"), extract_features("https://secure-update-acc.blogspot.com/")
    assert plain["url_norm"] == telltale["url_norm"] == "*.blogspot.com"
    assert (plain["host_n_hyphens"], telltale["host_n_hyphens"]) == (0.0, 2.0)
    assert plain["n_suspicious_words_host"] == 0.0 and telltale["n_suspicious_words_host"] >= 2.0
    assert telltale["host_length"] == len("secure-update-acc.blogspot.com") and telltale["url_length"] == len("secure-update-acc.blogspot.com")
    assert plain["is_hosting_platform"] == telltale["is_hosting_platform"] == 1.0 and telltale["n_subdomains"] == 1.0


def test_the_mark_cannot_be_part_of_a_host_and_duplicates_are_still_judged_by_the_address():
    assert not features.validate_url(f"https://{features.TENANT_MASK}.blogspot.com/").ok
    # cleaning the data compares addresses, not the text of the n-grams: two blogs stay two rows
    assert normalise_url("https://some-blog.blogspot.com/") == "some-blog.blogspot.com"
    assert normalise_url("https://other-blog.blogspot.com/") != normalise_url("https://some-blog.blogspot.com/")


def test_the_tenant_part_of_a_host_is_what_stands_in_front_of_its_platform():
    assert hosting.tenant_labels("some-blog.blogspot.com") == "some-blog"
    assert hosting.tenant_labels("a.b.pages.dev") == "a.b"
    assert hosting.tenant_labels("blogspot.com") == "" and hosting.tenant_labels("sites.google.com") == ""
    assert hosting.tenant_labels("shop.example.org") == "" and hosting.tenant_labels("198.51.100.7") == ""


# --------------------------------------------------------------------------------------------------
# look-alikes of names that are on no brand list
# --------------------------------------------------------------------------------------------------


def _lookalike(url: str, popular=POPULAR) -> tuple[float, float]:
    values = extract_features(url, popular)
    return values["brand_in_domain"], values["brand_in_subdomain"]


@pytest.mark.parametrize(
    "url",
    [
        "https://b00king.com/",  # digits in place of letters
        "https://wa1mart.com/login",
        "https://vvalmart.com/",  # two letters in place of one
        "https://wikipedіa.org/",  # one Cyrillic letter, as written
        "https://xn--wikipeda-zhh.org/",  # the same host as it is sent
        "https://zalаndo.de/konto",
        "https://b00king-reservations.com/",  # the look-alike is one word of the name
    ],
)
def test_a_name_that_reads_as_a_widely_used_site_fires_the_look_alike_feature_of_the_domain(url):
    assert idn.to_wire("wikipedіa.org") == "xn--wikipeda-zhh.org"
    assert _lookalike(url) == (1.0, 0.0)


def test_a_look_alike_in_front_of_another_domain_fires_the_feature_of_the_subdomain():
    assert _lookalike("https://b00king.secure-check.net/") == (0.0, 1.0)
    assert _lookalike("https://wikipedіa.somewhere.net/") == (0.0, 1.0)


@pytest.mark.parametrize(
    "url",
    [
        "https://nordwаld-kredit.de/",  # imitates nothing, but mixes two alphabets in one label
        "https://xn--nordwld-kredit-ztl.de/",
        "https://соре.com/",  # only letters that are twins of Latin letters, under a Latin ending
    ],
)
def test_a_name_that_mixes_alphabets_fires_it_without_any_list(url):
    assert idn.host_kind(features.parse_url(url).host) == "lookalike"
    assert extract_features(url)["brand_in_domain"] == 1.0  # no list given


@pytest.mark.parametrize(
    "url",
    [
        "https://booking.com/",  # the site itself
        "https://www.wikipedia.org/wiki/Phishing",
        "https://b00kings.com/",  # reads as "bookings", which is no reference name; and it is itself widely used
        "https://société.fr/",  # dropping an accent is not a trick (a name with accents is a fact, D-076)
        "https://z00m.us/",  # a reference name of four letters is too short to be imitated by rule
        "https://xn--80aswg.xn--p1ai/",  # a plain Cyrillic name
        "https://müller-reisen.de/",
        "https://level5.org/",  # reads as "levels", which is not on this list
        "https://shop.example.org/",
    ],
)
def test_ordinary_names_do_not_fire_it(url):
    assert _lookalike(url) == (0.0, 0.0)


def test_without_a_list_only_the_brand_list_and_mixed_alphabets_are_known():
    assert _lookalike("https://b00king.com/", popular=None) == (0.0, 0.0)
    assert _lookalike("https://paypa1.com/login", popular=None) == (1.0, 0.0)  # a brand, as since v1.0
    assert _lookalike("https://paypa1.com/login") == (1.0, 0.0)


def test_the_reference_names_come_from_the_list_and_leave_out_short_names_and_brands():
    names = reputation.PopularDomains(["wikipedia.org", "zoom.us", "paypal.com", "b00kings.com", "my-shop24.de", "booking.co.uk"]).imitable_names
    assert names == frozenset({"wikipedia", "booking"})  # six letters or more, letters only, not a brand


# --------------------------------------------------------------------------------------------------
# a look-alike spelling of a well-known name: one fact, three ways to make it (the feature brand_typo)
# --------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("url", ["https://xn--pypal-4ve.com/signin", "https://pаypal.com/signin", "https://xn--pypal-4ve.com/"])
def test_a_brand_with_a_foreign_letter_is_a_look_alike_spelling_and_not_a_typing_error(url):
    values = extract_features(url)
    assert (values["brand_in_domain"], values["brand_typo"]) == (1.0, 1.0)
    found = features.host_spelling(url)
    assert (found.kind, found.word, found.name) == ("reads_as", "pаypal", "paypal")  # the word as it is written


@pytest.mark.parametrize(
    ("url", "word", "brand"),
    [
        ("https://paypall.com/", "paypall", "paypal"),
        ("https://netfllix.com/", "netfllix", "netflix"),
        ("https://login.paypall.example.net/", "paypall", "paypal"),
        ("https://faceboook-login.com/", "faceboook", "facebook"),
    ],
)
def test_a_typing_error_in_plain_letters_is_still_one(url, word, brand):
    assert extract_features(url)["brand_typo"] == 1.0
    found = features.host_spelling(url)
    assert (found.kind, found.word, found.name) == ("typo", word, brand)


@pytest.mark.parametrize(
    ("url", "word", "name"),
    [
        ("https://paypa1.com/login", "paypa1", "paypal"),  # a digit in place of a letter: read, not mistyped
        ("http://rnicrosoft.com/account/signin", "rnicrosoft", "microsoft"),  # two letters in place of one
        ("https://www.g00gle-accounts.com/signin", "g00gle-accounts", "google"),
        ("https://b00king.com/", "b00king", "booking"),  # a widely used name that is on no brand list
        ("https://vvalmart.com/", "vvalmart", "walmart"),
        ("https://wikipedіa.org/", "wikipedіa", "wikipedia"),
        ("https://xn--wikipeda-zhh.org/", "wikipedіa", "wikipedia"),
        ("https://b00king.secure-check.net/", "b00king", "booking"),  # in front of another domain
    ],
)
def test_a_name_written_with_look_alike_characters_is_a_look_alike_spelling_of_what_it_reads_as(url, word, name):
    assert extract_features(url, POPULAR)["brand_typo"] == 1.0
    found = features.host_spelling(url, POPULAR)
    assert (found.kind, found.word, found.name) == ("reads_as", word, name)


@pytest.mark.parametrize("url", ["https://nordwаld-kredit.de/", "https://xn--nordwld-kredit-ztl.de/", "https://соре.com/"])
def test_a_label_that_mixes_alphabets_is_a_look_alike_spelling_without_any_list(url):
    assert extract_features(url)["brand_typo"] == 1.0  # no list given
    found = features.host_spelling(url)
    assert found.kind == "mixed" and found.name == "" and not found.word.isascii()


@pytest.mark.parametrize(
    "url",
    [
        "https://booking.com/", "https://www.wikipedia.org/wiki/Phishing", "https://www.paypal.com/signin",
        "https://b00kings.com/",  # itself widely used: a site in its own right
        "https://société.fr/", "https://z00m.us/", "https://xn--80aswg.xn--p1ai/", "https://müller-reisen.de/",
        "https://level5.org/", "https://shop.example.org/", "https://mail1.example.org/", "https://teams.example.com/",
        "https://secure-paypal-login.example.net/",  # the brand in plain letters is an impostor, not a look-alike spelling
        "http://198.51.100.7/paypa1",
    ],
)
def test_ordinary_names_are_not_look_alike_spellings(url):
    assert extract_features(url, POPULAR)["brand_typo"] == 0.0
    assert features.host_spelling(url, POPULAR) is None


def test_without_a_list_a_look_alike_spelling_needs_a_brand_or_mixed_alphabets():
    assert extract_features("https://b00king.com/")["brand_typo"] == 0.0 and features.host_spelling("https://b00king.com/") is None
    assert extract_features("https://paypa1.com/login")["brand_typo"] == 1.0


def test_the_fact_is_read_from_the_host_as_the_model_reads_it():
    # a typed address, a defanged one and the wire spelling are one host
    for text in ("https://Wikipedіa.org/", "hxxps://wikipedіa[.]org/", "xn--wikipeda-zhh.org"):
        assert features.host_spelling(text, POPULAR).name == "wikipedia"
    # on a platform the tenant's label is read like any other label in front of the domain
    assert features.host_spelling("https://pаypal.blogspot.com/").name == "paypal"
    assert extract_features("https://pаypal.blogspot.com/")["brand_typo"] == 1.0


# --------------------------------------------------------------------------------------------------
# the longest word of a name counts the marks that belong to its letters
# --------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "length"),
    [
        ("ท่องเที่ยว", 10),  # Thai, with two tone marks and a vowel sign
        ("हिन्दी", 6),  # Devanagari, with vowel signs and a virama
    ],
)
def test_the_longest_word_of_a_name_with_vowel_marks_is_the_whole_word(name, length):
    assert len(name) == length
    values = extract_features(f"https://{name}.com/")
    assert values["longest_token_length"] == length
    assert values["longest_token_length"] == extract_features(f"https://{idn.to_wire(name)}.com/")["longest_token_length"]


def test_the_longest_word_of_a_plain_address_is_counted_as_before():
    assert extract_features("https://secure-login.example.com/")["longest_token_length"] == 7  # "example"
    assert extract_features("https://www.example.org/a_b/c123456789d")["longest_token_length"] == 11  # c123456789d
