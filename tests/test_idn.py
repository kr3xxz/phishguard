"""Internationalised names: which alphabet a name is written in (v1.2).

A name in another alphabet is a fact about a site, not a trick. These tests pin the reading of that
fact; the look-alike rules that build on it come with the features of Phase C.
"""

from __future__ import annotations

import pytest

from phishguard import idn


@pytest.mark.parametrize(
    ("label", "expected"),
    [
        ("xn--mller-kva", "müller"),
        ("xn--80aswg", "сайт"),
        ("example", "example"),
        ("XN--MLLER-KVA", "müller"),  # host names are case-insensitive
        ("xn--café", "xn--café"),  # not punycode (it is not even ASCII): left as written
        ("", ""),
    ],
)
def test_a_punycode_label_is_decoded_and_anything_else_is_left_alone(label, expected):
    assert idn.decode_label(label) == expected


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("example", {"latin"}),
        ("müller", {"latin"}),
        ("сайт", {"cyrillic"}),
        ("ελ", {"greek"}),
        ("中国", {"han"}),
        ("ドメイン", {"katakana"}),
        ("こちら", {"hiragana"}),
        ("한국", {"hangul"}),
        ("مصر", {"arabic"}),
        ("pаypal", {"latin", "cyrillic"}),  # a Cyrillic a among Latin letters
        ("shop-24", {"latin"}),  # digits and hyphens belong to no alphabet
        ("2024", set()),
    ],
)
def test_the_alphabets_of_a_text_are_those_of_its_letters(text, expected):
    assert idn.scripts_of(text) == expected


@pytest.mark.parametrize(
    ("host", "expected"),
    [
        ("xn--mller-kva.de", "accented_latin"),
        ("www.xn--mller-kva.de", "accented_latin"),
        ("xn--80aswg.xn--p1ai", "cyrillic"),
        ("example.xn--p1ai", "cyrillic"),  # a plain name under a Cyrillic ending
        ("xn--fiqs8s.xn--fiqs8s", "east_asian"),
        ("xn--eckwd4c7c.xn--zckzah", "east_asian"),
        ("xn--3e0b707e.kr", "east_asian"),
        ("xn--wgbh1c.xn--wgbh1c", "arabic"),
        ("xn--qxam.gr", "greek"),
        ("xn--pypal-4ve.com", "mixed"),  # Latin letters with one Cyrillic letter in between
        ("example.com", "plain"),
        ("xn--tst-qla.example.com", "plain"),  # only a subdomain is internationalised: the site is plain
        ("192.168.1.10", "plain"),
    ],
)
def test_a_site_is_named_after_the_alphabet_of_its_registered_domain(host, expected):
    assert idn.site_script(host) == expected


def test_one_label_in_two_alphabets_is_mixed_but_a_name_and_its_ending_may_differ():
    assert idn.site_script("xn--80ak6aa92e.com") == "cyrillic"  # a Cyrillic name under .com is still one alphabet per label
    assert idn.site_script("xn--e1awd7f.com") == "cyrillic"


# --------------------------------------------------------------------------------------------------
# One name, two spellings (v1.2, Phase C)
# --------------------------------------------------------------------------------------------------

SPELLINGS = [
    ("сайт.рф", "xn--80aswg.xn--p1ai"),
    ("müller.de", "xn--mller-kva.de"),
    ("bücher.example.com", "xn--bcher-kva.example.com"),
    ("shop.münchen.de", "shop.xn--mnchen-3ya.de"),
    ("straße.de", "xn--strae-oqa.de"),  # as browsers spell it today, not "strasse"
    ("例え.jp", "xn--r8jz45g.jp"),
    ("例え.テスト", "xn--r8jz45g.xn--zckzah"),
]


@pytest.mark.parametrize(("written", "wire"), SPELLINGS)
def test_a_host_has_one_wire_spelling_and_one_written_spelling(written, wire):
    assert idn.to_wire(written) == wire
    assert idn.to_shown(wire) == written
    assert idn.to_wire(wire) == wire and idn.to_shown(written) == written  # each is left alone in its own spelling


@pytest.mark.parametrize("host", ["example.com", "www.example.co.uk", "192.168.1.10", "localhost", "", "a..b"])
def test_a_plain_host_is_the_same_in_both_spellings(host):
    assert idn.to_wire(host) == host and idn.to_shown(host) == host


def test_the_wire_spelling_does_not_depend_on_how_an_accent_was_typed():
    composed, decomposed = "m\u00fcller.de", "mu\u0308ller.de"  # one character, or u followed by a combining mark
    assert composed != decomposed
    assert idn.to_wire(composed) == idn.to_wire(decomposed) == "xn--mller-kva.de"


@pytest.mark.parametrize("host", ["xn--9.com", "xn--.com", "xn--abc-.com"])
def test_a_label_that_only_pretends_to_be_punycode_is_shown_as_written(host):
    # "xn--9" is cut off, "xn--" encodes nothing, and "xn--abc-" would decode to the plain word "abc",
    # which nobody writes that way: none of them is the spelling of a name in another alphabet
    assert idn.to_shown(host) == host
