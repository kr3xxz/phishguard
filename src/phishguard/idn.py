"""Internationalised domain names (v1.2): which alphabet a name is written in.

A domain name in Cyrillic, Chinese, Arabic or accented Latin letters is written on the wire as a
punycode label (``xn--...``). v1.0 and v1.1 treated every such label as a look-alike, because their
training data held 115 phishing and 1 legitimate URL of that kind. Most of them are ordinary sites
of people who do not write in ASCII. This module reads the fact: the alphabets of a label and the
alphabet a site is named in. Pure text processing; nothing is looked up.
"""

from __future__ import annotations

import unicodedata

from phishguard import features

# The first word of a character's Unicode name is its alphabet ("CYRILLIC SMALL LETTER A"). Three
# spellings are folded so that Chinese characters and the Japanese sound mark land where they belong.
_ALIASES: dict[str, str] = {"cjk": "han", "ideographic": "han", "katakana-hiragana": "katakana"}
_EAST_ASIAN: frozenset[str] = frozenset({"han", "hiragana", "katakana", "hangul", "bopomofo"})
#: Alphabet -> the group a site is reported under.
_GROUPS: dict[str, str] = {
    "latin": "accented_latin",
    "cyrillic": "cyrillic",
    "greek": "greek",
    **dict.fromkeys(_EAST_ASIAN, "east_asian"),
    "arabic": "arabic",
    "hebrew": "hebrew",
    **dict.fromkeys(
        ("devanagari", "bengali", "tamil", "telugu", "gujarati", "kannada", "malayalam", "gurmukhi", "sinhala", "oriya"), "indic"
    ),
    **dict.fromkeys(("thai", "lao", "khmer", "myanmar"), "southeast_asian"),
    **dict.fromkeys(("georgian", "armenian"), "caucasian"),
}


def decode_label(label: str) -> str:
    """One host label as its letters, in lower case: a punycode label is decoded, any other is kept.

    A label that starts with ``xn--`` and is not valid punycode is returned as written.
    """
    lowered = label.lower()
    if not lowered.startswith("xn--"):
        return lowered
    try:
        return lowered[4:].encode("ascii").decode("punycode")
    except ValueError:  # UnicodeError is a ValueError
        return lowered


def _wire_label(label: str) -> str:
    if label.isascii():
        return label
    try:
        return "xn--" + unicodedata.normalize("NFC", label.lower()).encode("punycode").decode("ascii")
    except ValueError:  # not text that can be a label; left as written
        return label


def to_wire(host: str) -> str:
    """A host in its wire spelling: every label that is not ASCII becomes ``xn--`` and its punycode.

    ``сайт.рф`` -> ``xn--80aswg.xn--p1ai``. The punycode is that of the label as browsers send it
    today (lower case, composed accents; ``straße`` keeps its ß). ASCII labels are left alone, so a
    host that is already in its wire spelling comes back unchanged.
    """
    if host.isascii():
        return host
    return ".".join(_wire_label(label) for label in host.split("."))


def _shown_label(label: str) -> str:
    text = decode_label(label)
    # A label that is cut off, that encodes nothing or that decodes to a plain ASCII word is not the
    # spelling of a name in another alphabet: it stays as written.
    return label if not text or text.isascii() else text


def to_shown(host: str) -> str:
    """A host as its name is written: every punycode label decoded (``xn--80aswg.xn--p1ai`` ->
    ``сайт.рф``). The opposite of :func:`to_wire`; a host without punycode comes back unchanged."""
    if "xn--" not in host:
        return host
    return ".".join(_shown_label(label) if label.startswith("xn--") else label for label in host.split("."))


def scripts_of(text: str) -> set[str]:
    """The alphabets of the letters of ``text`` (digits, hyphens and marks belong to none)."""
    found: set[str] = set()
    for char in text:
        if not char.isalpha():
            continue
        word = unicodedata.name(char, "unknown").split(" ", 1)[0].lower()
        found.add(_ALIASES.get(word, word))
    return found


def label_script(text: str) -> str:
    """The group of one decoded label: one alphabet, ``east_asian`` for the combinations that Chinese,
    Japanese and Korean names use, ``mixed`` for any other label written in two alphabets."""
    scripts = scripts_of(text)
    if not scripts:
        return "other"
    if scripts & _EAST_ASIAN and scripts <= _EAST_ASIAN | {"latin"}:
        return "east_asian"
    if len(scripts) > 1:
        return "mixed"
    return _GROUPS.get(next(iter(scripts)), "other")


#: Cyrillic letters that look like a lower-case Latin letter (a c e o p x y i j s h d l q w).
LATIN_TWINS: frozenset[str] = frozenset("асеорхуіјѕһԁӏԛԝ")


def is_lookalike_label(text: str, latin_ending: bool) -> bool:
    """True when one label, as it is written, is a look-alike by its letters alone: it mixes two
    alphabets, or it consists only of letters that are twins of Latin letters while the ending of
    the host is a Latin one (``аррӏе`` under ``.com``). A label in plain ASCII never is."""
    if text.isascii():
        return False
    letters = [char for char in text if char.isalpha()]
    return label_script(text) == "mixed" or (latin_ending and bool(letters) and all(char in LATIN_TWINS for char in letters))


def host_kind(host: str) -> str:
    """What kind of name a host has, for the reasons (v1.2): ``plain`` when no label is written in
    another alphabet; ``lookalike`` when a label mixes two alphabets, or consists only of letters
    that are twins of Latin letters while the ending is a Latin one (``аррӏе.com``); otherwise the
    alphabet group of the first such label (``cyrillic``, ``accented_latin``, ...). Every label of
    the host counts, a subdomain and the ending included.
    """
    host = to_wire(host.lower().strip("."))
    if not host or "xn--" not in host or features.is_ip_host(host):
        return "plain"
    written = [_shown_label(label) for label in host.split(".")]
    foreign = [text for text in written if not text.isascii()]
    if not foreign:
        return "plain"
    latin_ending = written[-1].isascii()
    if any(is_lookalike_label(text, latin_ending) for text in foreign):
        return "lookalike"
    return label_script(foreign[0])


def site_script(host: str) -> str:
    """The alphabet group that the registered domain of ``host`` is named in.

    ``plain`` when the name and its public suffix are ASCII (also for an IP address and for a plain
    site with an internationalised subdomain); otherwise the group of the name itself, or of its
    ending when the name is ASCII under an internationalised ending.
    """
    host = host.lower().strip(".")
    if not host or features.is_ip_host(host):
        return "plain"
    _, domain, suffix = features.split_host(host)
    # without a known public suffix the whole host comes back as the name, dots included
    for label in (*domain.split("."), *suffix.split(".")):
        text = decode_label(label)
        if text and not text.isascii():
            return label_script(text)
    return "plain"
