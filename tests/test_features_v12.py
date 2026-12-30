"""Features of v1.2: an internationalised name is read as it is written, whichever way it is spelled.

A host in another alphabet travels as punycode (``xn--80aswg.xn--p1ai`` for ``сайт.рф``). v1.0 and
v1.1 counted the characters of that encoding: two hyphens and a few digits per label that the name
does not have, a long "word" without vowels. And they read the two spellings of one name as two
different addresses. Since v1.2:

* the model's text (``url_norm``, which the n-grams read), the ending (``tld``), ``has_punycode``,
  the popularity list and the hosting list always read the wire spelling;
* lengths, counts of hyphens, digits and letters, entropy and the consonant ratio read the name as
  written.

Letting the n-grams read the written name as well was tried and withdrawn: 37 instead of 31 of the
437 legitimate names at High and 0.6 points less validation recall at the operating point (Cyrillic
letters are in 64 training rows, most of them phishing; ``docs/PROGRESS.md``, v1.2 Phase C).
"""

from __future__ import annotations

import math

import pytest

from phishguard import reputation
from phishguard.features import FEATURE_NAMES, extract_features

TWO_SPELLINGS = [
    ("https://сайт.рф/", "https://xn--80aswg.xn--p1ai/"),
    ("http://www.müller.de/kontakt?x=1", "http://www.xn--mller-kva.de/kontakt?x=1"),
    ("https://例え.jp/", "https://xn--r8jz45g.jp/"),
    ("https://shop.bücher.example.com/a/b", "https://shop.xn--bcher-kva.example.com/a/b"),
    ("https://САЙТ.РФ/", "https://xn--80aswg.xn--p1ai/"),  # host names are case-insensitive
]


@pytest.mark.parametrize(("written", "wire"), TWO_SPELLINGS)
def test_the_two_spellings_of_a_name_give_the_same_features(written, wire):
    assert extract_features(written) == extract_features(wire)


def test_a_cyrillic_name_is_counted_as_it_is_written():
    values = extract_features("https://xn--80aswg.xn--p1ai/")  # сайт.рф: four letters, a dot, two letters
    assert (values["url_norm"], values["tld"]) == ("xn--80aswg.xn--p1ai", "xn--p1ai")  # the model's text stays the wire spelling
    assert values["has_punycode"] == 1.0 and values["has_non_ascii"] == 0.0
    assert (values["url_length"], values["host_length"], values["domain_length"]) == (7.0, 7.0, 4.0)
    assert (values["n_letters"], values["n_digits"], values["host_n_digits"], values["longest_digit_run"]) == (6.0, 0.0, 0.0, 0.0)
    assert (values["n_hyphens"], values["host_n_hyphens"], values["n_dots"], values["n_other_special"]) == (0.0, 0.0, 1.0, 0.0)
    assert values["longest_token_length"] == 4.0 and values["digit_ratio"] == 0.0
    assert values["letter_ratio"] == pytest.approx(6 / 7)
    assert values["host_entropy"] == pytest.approx(math.log2(7))  # seven different characters, each once
    assert values["consonant_vowel_ratio"] == 0.0  # no Latin letter to count


def test_an_accented_latin_name_is_counted_as_it_is_written():
    values = extract_features("https://xn--mller-kva.de/")  # müller.de
    assert (values["host_length"], values["domain_length"], values["n_letters"]) == (9.0, 6.0, 8.0)
    assert (values["n_hyphens"], values["host_n_hyphens"], values["n_digits"]) == (0.0, 0.0, 0.0)
    assert values["letter_ratio"] == pytest.approx(8 / 9)
    assert values["consonant_vowel_ratio"] == 2.0  # m, l, l, r against u (under its dots) and e


def test_a_hyphen_and_digits_that_belong_to_the_name_are_still_counted():
    values = extract_features("https://café-24.fr/")
    assert values["has_punycode"] == 1.0
    assert (values["n_hyphens"], values["host_n_hyphens"]) == (1.0, 1.0)
    assert (values["n_digits"], values["host_n_digits"], values["longest_digit_run"]) == (2.0, 2.0, 2.0)
    assert (values["domain_length"], values["host_length"]) == (7.0, 10.0)


def test_marks_that_belong_to_a_letter_are_not_punctuation():
    values = extract_features("https://น้ำ.com/")  # Thai: a consonant, a tone mark above it, a vowel
    assert values["n_other_special"] == 0.0
    assert (values["n_letters"], values["host_length"]) == (6.0, 7.0)
    assert values["letter_ratio"] == pytest.approx(6 / 7)


def test_an_internationalised_subdomain_of_a_plain_site_is_read_the_same_way():
    values = extract_features("https://xn--80aswg.example.com/")  # сайт.example.com
    assert values["has_punycode"] == 1.0 and values["tld"] == "com"
    assert (values["host_n_hyphens"], values["host_n_digits"], values["host_length"]) == (0.0, 0.0, 16.0)


def test_non_ascii_text_after_the_host_is_still_reported():
    assert extract_features("https://example.com/über")["has_non_ascii"] == 1.0
    both = extract_features("https://сайт.рф/страница")
    assert both["has_punycode"] == 1.0 and both["has_non_ascii"] == 1.0
    assert extract_features("https://сайт.рф/page")["has_non_ascii"] == 0.0  # the host has its own feature


def test_the_text_of_the_model_is_the_wire_spelling_whichever_way_the_host_was_typed():
    assert extract_features("http://www.müller.de/kontakt?x=1")["url_norm"] == "xn--mller-kva.de/kontakt?x=1"
    assert extract_features("https://shop.bücher.example.com:8080/a")["url_norm"] == "shop.xn--bcher-kva.example.com:8080/a"
    assert extract_features("https://user@例え.jp/")["url_norm"] == "user@xn--r8jz45g.jp"
    assert extract_features("https://www.example.com/a")["url_norm"] == "example.com/a"


def test_a_label_that_only_pretends_to_be_punycode_is_counted_as_written():
    values = extract_features("https://xn--9.com/")
    assert values["has_punycode"] == 1.0 and values["url_norm"] == "xn--9.com"
    assert (values["host_n_hyphens"], values["host_n_digits"], values["host_length"]) == (2.0, 1.0, 9.0)


def test_a_widely_used_internationalised_site_is_recognised_in_either_spelling():
    listed = reputation.PopularDomains(["xn--80aswg.xn--p1ai"])  # popularity lists use the wire spelling
    for url in ("https://сайт.рф/login", "https://xn--80aswg.xn--p1ai/login"):
        values = extract_features(url, listed)
        assert values["popular_main_1k"] == 1.0 and values["sign_in_words_unvouched"] == 0.0


def test_a_brand_in_look_alike_letters_is_still_an_impostor_in_either_spelling():
    for url in ("https://xn--pypal-4ve.com/signin", "https://pаypal.com/signin"):  # the second a is Cyrillic
        values = extract_features(url)
        assert values["brand_in_domain"] == 1.0 and values["has_punycode"] == 1.0
        assert (values["host_n_hyphens"], values["host_n_digits"], values["domain_length"]) == (0.0, 0.0, 6.0)


def test_plain_addresses_are_read_exactly_as_before():
    values = extract_features("https://www.secure-login1.example.co.uk/a-b/c?d=1")
    assert values["url_norm"] == "secure-login1.example.co.uk/a-b/c?d=1" and values["tld"] == "co.uk"
    assert (values["host_n_hyphens"], values["n_hyphens"], values["host_n_digits"], values["n_digits"]) == (1.0, 2.0, 1.0, 2.0)
    assert (values["host_length"], values["domain_length"], values["has_punycode"], values["has_non_ascii"]) == (27.0, 7.0, 0.0, 0.0)


def test_no_feature_was_added_or_removed():
    # Phase C counted the training rows whose host mixes alphabets in one label: none, in either class.
    # A feature for it could not be learned, so the set of features is that of v1.1 (decision D-076).
    assert len(FEATURE_NAMES) == 50
