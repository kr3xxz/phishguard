"""One fact, one reason, for names written with a letter of another alphabet (v1.6, decision D-136).

``wikipedia.org`` with a Cyrillic letter used to get two reasons: that the name reads as a well-known
one, and that it mixes two alphabets. They are one fact. As long as the model counted both against the
address the second was only a repetition; model 1.6 counts the alphabet slightly in favour, and the
reader would have seen one fact twice with opposite arrows.
"""

from __future__ import annotations

import pandas as pd
import pytest

from phishguard import explain, model, reputation
from phishguard.features import build_feature_frame

UP, DOWN = 1, -1
IN_ITS_FAVOUR = ", which counts in its favour here"
POPULAR = reputation.PopularDomains(["wikipedia.org", "booking.com", "github.io", "blogspot.com", "example.com"])
A, I = chr(0x430), chr(0x456)  # the Cyrillic letters that look like a and i
ALPHABET, LOOK_ALIKE = "punycode", "brand"  # the topics of the two reasons


@pytest.fixture(scope="module")
def trained(tiny_urls):
    frame = pd.concat([tiny_urls, build_feature_frame(tiny_urls["url"].tolist())], axis=1)
    held = frame["domain"].isin(frame["domain"].drop_duplicates().sample(frac=0.25, random_state=0))
    return model.fit_final(frame[~held].reset_index(drop=True), frame[held].reset_index(drop=True),
                           C=1.0, min_df=1, tld_min_frequency=1, calibration="sigmoid")


def reasons_of(trained, url: str) -> tuple[dict[str, dict], object]:
    frame = build_feature_frame([url], trained.popular)
    frame.insert(0, "url", [url])
    items = [item for item in explain.all_reasons(trained, frame)[0] if item["topic"] != "ngrams"]  # those have two of their own
    assert len({item["topic"] for item in items}) == len(items)
    return {item["topic"]: item for item in items}, explain.contributions(trained, frame)[0]


@pytest.mark.parametrize(
    ("url", "sentence"),
    [
        ("https://xn--pypal-4ve.com/signin",
         f"The name 'p{A}ypal' in the host is written with a letter of another alphabet and reads as the well-known brand 'paypal' ('xn--pypal-4ve.com' shows as 'p{A}ypal.com')"),
        (f"https://www.wikiped{I}a.org/wiki",
         f"The name 'wikiped{I}a' in the host is written with a letter of another alphabet and reads as 'wikipedia', the name of a widely used site "
         f"('xn--wikipeda-zhh.org' shows as 'wikiped{I}a.org')"),
    ],
)
def test_the_reason_about_a_foreign_letter_says_how_the_address_is_sent_and_shown(url, sentence):
    assert explain.spelling_sentence(url, POPULAR) == explain.spelling_sentence(url, POPULAR, UP) == sentence
    assert explain.spelling_sentence(url, POPULAR, DOWN) == sentence + IN_ITS_FAVOUR


@pytest.mark.parametrize("url", ["https://paypa1.com/", "http://rnicrosoft.com/", "https://paypall.com/login", "https://b00king.com/"])
def test_a_name_in_plain_letters_is_sent_as_it_is_written(url):
    assert " shows as " not in explain.spelling_sentence(url, POPULAR, UP)


@pytest.mark.parametrize("url", ["https://xn--pypal-4ve.com/signin", f"https://p{A}ypal.github.io/", f"https://p{A}ypal.blogspot.cz/", f"https://p{A}ypal.xn--80aswg.xn--p1ai/", f"https://www.p{A}ypa1.com/"])
def test_a_name_that_a_foreign_letter_makes_read_as_another_is_one_reason(trained, url):
    items, part = reasons_of(trained, url)
    assert LOOK_ALIKE in items and ALPHABET not in items
    assert "reads as the well-known brand 'paypal'" in items[LOOK_ALIKE]["text"]
    assert " ('xn--" in items[LOOK_ALIKE]["text"] and "www." not in items[LOOK_ALIKE]["text"]
    look_alike = sum(part.numeric[name] for name in ("brand_in_domain", "brand_in_subdomain", "brand_typo"))
    alphabet = sum(part.numeric[name] for name in ("has_punycode", "host_entropy", "consonant_vowel_ratio"))
    assert items[LOOK_ALIKE]["weight"] == pytest.approx(look_alike + alphabet)
    # nothing is lost or counted twice
    assert sum(item["weight"] for topic, item in items.items() if topic != "tld") == pytest.approx(sum(part.numeric.values()))


@pytest.mark.parametrize(
    ("url", "word"),
    [
        ("https://paypal.xn--80aswg.xn--p1ai/", "well-known brand name"),  # a brand in plain letters on a site with a Cyrillic name
        ("https://paypall.xn--80aswg.xn--p1ai/", "typing error"),
        ("https://paypa1.xn--80aswg.xn--p1ai/", "digit"),
        (f"https://paypa1.p{A}ypal.com/", "digit"),  # one label with a digit, another with a foreign letter
    ],
)
def test_two_facts_about_a_host_stay_two_reasons(trained, url, word):
    items, _ = reasons_of(trained, url)
    assert word in items[LOOK_ALIKE]["text"] and ALPHABET in items
    assert "alphabet" in items[ALPHABET]["text"] or "Cyrillic" in items[ALPHABET]["text"]
