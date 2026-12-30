"""Reasons for the facts that v1.3 adds or reads differently.

* A look-alike spelling of a well-known name is worded for the way it was made: a typing error is
  called one, a name written with look-alike characters is said to read as what it imitates, and a
  brand written with a foreign letter is never "one typing error away" (v1.2 said so).
* On a user-content platform the n-grams do not read the name that the tenant chose. A quoted piece
  of text shows the mark and says what it stands for; the other reasons still read the name.
* A platform that the candidate rule found (a domain that hands out subdomains) is named as that.
"""

from __future__ import annotations

import pandas as pd
import pytest

from phishguard import config, explain, features, model, reputation
from phishguard.features import build_feature_frame

UP, DOWN = 1, -1
TOWARDS_PHISHING = ", which counts as a sign of phishing here"
IN_ITS_FAVOUR = ", which counts in its favour here"
POPULAR = reputation.PopularDomains(
    ["wikipedia.org", "booking.com", "walmart.com", "blogspot.com", "github.io", "dynadot.com", "graph.org", "example.com"]
)
MARK_NOTE = " (the * stands for the name that the author of the page chose on the platform; the model does not read it)"


# --------------------------------------------------------------------------------------------------
# a look-alike spelling is worded for the way it was made
# --------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("url", "sentence"),
    [
        ("https://paypall.com/login", "The name 'paypall' in the host is one typing error away from the well-known brand 'paypal'"),
        ("https://xn--pypal-4ve.com/signin",  # how the address is sent and shown: since v1.6 (D-136)
         "The name 'pаypal' in the host is written with a letter of another alphabet and reads as the well-known brand 'paypal' ('xn--pypal-4ve.com' shows as 'pаypal.com')"),
        ("https://paypa1.com/", "The name 'paypa1' in the host is written with a digit in place of a letter and reads as the well-known brand 'paypal'"),
        ("http://rnicrosoft.com/", "The name 'rnicrosoft' in the host is written with two letters in place of one and reads as the well-known brand 'microsoft'"),
        ("https://b00king.com/", "The name 'b00king' in the host is written with digits in place of letters and reads as 'booking', the name of a widely used site"),
        ("https://wikipedіa.org/",
         "The name 'wikipedіa' in the host is written with a letter of another alphabet and reads as 'wikipedia', the name of a widely used site "
         "('xn--wikipeda-zhh.org' shows as 'wikipedіa.org')"),
        ("https://vvalmart.com/", "The name 'vvalmart' in the host is written with two letters in place of one and reads as 'walmart', the name of a widely used site"),
        ("https://modern-paypa1.example.net/", "The name 'modern-paypa1' in the host is written with a digit in place of a letter and reads as the well-known brand 'paypal'"),
    ],
)
def test_a_look_alike_spelling_is_worded_for_the_way_it_was_made(url, sentence):
    assert explain.spelling_sentence(url, POPULAR, UP) == sentence
    assert explain.spelling_sentence(url, POPULAR) == sentence  # the bare fact reads as a warning sign
    assert explain.spelling_sentence(url, POPULAR, DOWN) == sentence + IN_ITS_FAVOUR


@pytest.mark.parametrize(
    ("url", "reads_as"),
    [
        # The brand list files a name under one brand. A name that several brands share ("office",
        # "youtube") or that is a brand's second domain ("steampowered", "audible") must be named as
        # what the address reads as, not as whichever brand the list happens to file it under.
        ("http://0ffice-inbox.example.net/", "'office', a name that belongs to a well-known brand"),
        ("http://steampovvered.com/login", "'steampowered', a name that belongs to a well-known brand"),
        ("https://y0utube.com/", "'youtube', a name that belongs to a well-known brand"),
        ("https://audib1e.com/", "'audible', a name that belongs to a well-known brand"),
        ("https://micr0soft.com/", "the well-known brand 'microsoft'"),
        ("https://faceb00k.com/", "the well-known brand 'facebook'"),
        ("http://amaz0nlockedupdate.com", "the well-known brand 'amazon'"),  # the brand is part of a longer word
    ],
)
def test_the_sentence_names_what_the_address_reads_as_and_not_the_brand_that_the_list_files_it_under(url, reads_as):
    sentence = explain.spelling_sentence(url, POPULAR, UP)
    assert sentence.endswith(" and reads as " + reads_as), sentence
    assert "sharepoint" not in sentence and "steamcommunity" not in sentence and "'google'" not in sentence


@pytest.mark.parametrize("url", ["https://xn--pypal-4ve.com/signin", "https://pаypal.com/", "https://wikipedіa.org/login", "https://paypa1.com/"])
def test_only_a_slip_in_plain_letters_is_called_a_typing_error(url):
    assert "typing error" not in explain.spelling_sentence(url, POPULAR, UP)


def test_a_host_without_a_look_alike_spelling_says_so_and_mixed_alphabets_are_left_to_the_sentence_about_the_name():
    assert explain.spelling_sentence("https://www.example.org/", POPULAR) == "No name in the host is a look-alike spelling of a well-known name"
    assert explain.spelling_sentence("https://www.example.org/", POPULAR, UP) == (
        "No name in the host is a look-alike spelling of a well-known name" + TOWARDS_PHISHING
    )
    # a label that mixes alphabets and reads as nothing: one fact, said by the sentence about the name
    mixed = explain.spelling_sentence("https://nordwаld-kredit.de/", POPULAR, UP)
    assert mixed == explain.name_sentence("xn--nordwld-kredit-ztl.de", UP)
    assert mixed.startswith("A name in the host mixes letters of two alphabets ('xn--nordwld-kredit-ztl.de' shows as 'nordwаld-kredit.de')")


# --------------------------------------------------------------------------------------------------
# what a quoted piece of text shows when the tenant's name is not read
# --------------------------------------------------------------------------------------------------


def test_a_quote_that_shows_the_mark_says_what_it_stands_for():
    assert explain.quote_sentence("*.blogspot.com/login", 0, 14, "legitimate") == (
        "The text '*.blogspot.com' resembles legitimate addresses in the training data" + MARK_NOTE
    )
    assert explain.quote_sentence("*.weebly.com", 0, 12, "phishing") == "The text '*.weebly.com' resembles phishing addresses in the training data" + MARK_NOTE
    # a quote that lies after the mark needs no note, and an ordinary address never does
    assert explain.quote_sentence("*.blogspot.com/login", 15, 20, "phishing") == "The text 'login' resembles phishing addresses in the training data"
    assert explain.quote_sentence("example.com/a*b", 12, 15, "phishing") == "The text 'a*b' resembles phishing addresses in the training data"


def test_the_address_the_reasons_read_has_the_tenant_name_in_place():
    assert features.read_address("https://Some-Blog.blogspot.cz/Login?x=1#top") == "some-blog.blogspot.com/Login?x=1"
    assert features.read_address("hxxps://www[.]сайт.рф/") == "xn--80aswg.xn--p1ai"
    assert features.read_address("https://user@some-blog.blogspot.com:8080/x") == "user@some-blog.blogspot.com:8080/x"
    for url in ("https://www.example.org/a/b?c=d", "http://198.51.100.7/login.php", "https://bit.ly/3abcde"):
        assert features.read_address(url) == features.extract_features(url)["url_norm"]  # no tenant: the same text


# --------------------------------------------------------------------------------------------------
# a platform that the candidate rule found
# --------------------------------------------------------------------------------------------------


def test_a_domain_that_hands_out_subdomains_is_named_as_that():
    assert "dynadot.com" in config.USER_CONTENT_TENANT_DOMAINS
    typed = "https://sitebuilder172504.dynadot.com/"
    assert explain.hosting_sentence("sitebuilder172504.dynadot.com", 1.0, POPULAR, UP, typed=typed) == (
        "Hosted on an address that dynadot.com hands out to its customers, where anyone can publish pages; its popularity is not counted"
    )
    assert explain.hosting_sentence("sitebuilder172504.dynadot.com", 1.0, None, DOWN) == (
        "Hosted on an address that dynadot.com hands out to its customers, where anyone can publish pages" + IN_ITS_FAVOUR
    )
    # the platforms known before v1.3 keep their sentence
    assert explain.hosting_sentence("someone.github.io/x", 1.0, POPULAR, UP) == (
        "Hosted on a platform where anyone can publish pages (github.io); its popularity is not counted"
    )
    assert explain.hosting_sentence("graph.org/Kundenservice-12-03", 1.0, POPULAR, UP) == (
        "Hosted on a platform where anyone can publish pages (graph.org); its popularity is not counted"
    )


# --------------------------------------------------------------------------------------------------
# the reasons of a model
# --------------------------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def trained(tiny_urls):
    frame = pd.concat([tiny_urls, build_feature_frame(tiny_urls["url"].tolist())], axis=1)
    held = frame["domain"].isin(frame["domain"].drop_duplicates().sample(frac=0.25, random_state=0))
    return model.fit_final(frame[~held].reset_index(drop=True), frame[held].reset_index(drop=True),
                           C=1.0, min_df=1, tld_min_frequency=1, calibration="sigmoid")


def everything(trained, url: str) -> list[dict]:
    frame = build_feature_frame([url], trained.popular)
    frame.insert(0, "url", [url])
    return explain.all_reasons(trained, frame)[0]


def closes_with_its_arrow(item: dict) -> bool:
    if item["text"].endswith(IN_ITS_FAVOUR):
        return item["direction"] == "decreases"
    if item["text"].endswith(TOWARDS_PHISHING):
        return item["direction"] == "increases"
    return True


@pytest.mark.parametrize(
    ("url", "fact"),
    [
        ("https://xn--pypal-4ve.com/signin", "The name 'pаypal' in the host is written with a letter of another alphabet and reads as the well-known brand 'paypal' "
                                             "('xn--pypal-4ve.com' shows as 'pаypal.com')"),
        ("https://paypall.com/login", "The name 'paypall' in the host is one typing error away from the well-known brand 'paypal'"),
        ("http://rnicrosoft.com/account", "The name 'rnicrosoft' in the host is written with two letters in place of one and reads as the well-known brand 'microsoft'"),
    ],
)
def test_the_reason_about_a_look_alike_spelling_is_the_sentence_for_how_it_was_made(trained, url, fact):
    brand = [item for item in everything(trained, url) if item["topic"] == "brand"]
    assert len(brand) == 1
    assert brand[0]["text"] in (fact, fact + IN_ITS_FAVOUR) and closes_with_its_arrow(brand[0])
    assert "typing error" not in brand[0]["text"] or "paypall" in url


def test_a_label_that_mixes_alphabets_and_reads_as_nothing_is_one_reason(trained):
    # the look-alike features fire for it, and the sentence about the name already says what it is
    frame = build_feature_frame(["https://xn--nordwld-kredit-ztl.de/"], trained.popular)
    items, part = explain.all_reasons(trained, frame)[0], explain.contributions(trained, frame)[0]
    topics = {item["topic"] for item in items}
    assert "punycode" in topics and "brand" not in topics
    name = next(item for item in items if item["topic"] == "punycode")
    assert name["text"].startswith("A name in the host mixes letters of two alphabets")
    own = part.numeric["has_punycode"] + part.numeric["host_entropy"] + part.numeric["consonant_vowel_ratio"]
    look_alike = part.numeric["brand_in_domain"] + part.numeric["brand_in_subdomain"] + part.numeric["brand_typo"]
    assert name["weight"] == pytest.approx(own + look_alike)
    # every numeric term is still counted exactly once
    assert sum(item["weight"] for item in items if item["topic"] not in ("tld", "ngrams")) == pytest.approx(sum(part.numeric.values()))


def test_the_reasons_of_a_tenant_read_its_name_and_no_quote_shows_it(trained):
    url = "https://secure-update-acc.blogspot.com/login"
    items = everything(trained, url)
    words = next(item for item in items if item["topic"] == "sign_in_words")
    assert "'secure'" in words["text"] and "'update'" in words["text"] and "'login'" in words["text"]
    hosting = next(item for item in items if item["topic"] == "hosting_platform")
    assert "(blogspot.com)" in hosting["text"]
    for item in items:
        if item["topic"] == "ngrams":
            assert "secure-update-acc" not in item["text"]
            assert ("*" in item["text"]) == item["text"].endswith(MARK_NOTE)
        assert closes_with_its_arrow(item), item


def test_a_tenant_name_in_another_alphabet_is_still_named_as_it_is_written(trained):
    name = next(item for item in everything(trained, "https://xn--80aswg.blogspot.com/") if item["topic"] == "punycode")
    assert name["text"].startswith("The host name is written in Cyrillic letters ('сайт.blogspot.com')")
    # Without the typed address (a table that has none) the reasons have only the text with the mark:
    # they cannot name the alphabet, and must not call the name plain.
    frame = build_feature_frame(["https://xn--80aswg.blogspot.com/"], trained.popular)
    blind = next(item for item in explain.all_reasons(trained, frame)[0] if item["topic"] == "punycode")
    assert blind["text"].startswith("The host name is written in letters outside the basic Latin alphabet")
    assert "plain Latin letters" not in blind["text"]
