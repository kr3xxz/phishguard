"""URL parsing and hand-crafted features. Pure functions: a string goes in, numbers come out.

Nothing in this module touches the network. The public-suffix list is the snapshot bundled with
tldextract; live fetching and the on-disk cache are both switched off.
"""

from __future__ import annotations

import ipaddress
import math
import re
import unicodedata
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, replace
from functools import lru_cache
from urllib.parse import unquote

import numpy as np
import pandas as pd
import tldextract

from phishguard import config

# hosting.py, idn.py and reputation.py import this module too. That is safe because all four only use
# each other inside functions, never while they are being imported.
from phishguard import hosting, idn, reputation  # noqa: E402, I001

# Bundled suffix-list snapshot only: no download (suffix_list_urls=()) and no cache directory
# (the default cache lives in the user profile, outside the project).
_EXTRACT = tldextract.TLDExtract(cache_dir=None, suffix_list_urls=(), fallback_to_snapshot=True)

_WEB_SCHEMES = ("http", "https")
_SCHEME_RE = re.compile(r"([A-Za-z][A-Za-z0-9+.\-]*):")
_AUTHORITY_END_RE = re.compile(r"[/\\?#]")
# Full stops of other scripts that IDNA (and therefore every browser) treats as the dot between labels.
_IDNA_DOTS = str.maketrans({"。": ".", "．": ".", "｡": "."})
_IPV4_PART_RE = re.compile(r"(?:0[xX][0-9a-fA-F]*|[0-9]+)\Z")

# --------------------------------------------------------------------------------------------------
# Parsing
# --------------------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ParsedURL:
    """The parts of a URL. Missing parts are empty strings; nothing is ever ``None``."""

    scheme: str  # lower case, "" when the input has no scheme
    userinfo: str  # text before "@" in the authority
    host: str  # lower case, percent-decoded, without port, brackets or trailing dot
    port: str  # digits, or ""
    path: str  # starts with "/" (or "\\") when present
    query: str  # without the leading "?"
    fragment: str  # without the leading "#"


def parse_url(text: str) -> ParsedURL:
    """Split ``text`` into URL parts without ever raising.

    The parser is deliberately tolerant, like a browser address bar: the scheme is optional,
    ``http:/host`` and ``http:\\\\host`` are accepted, and anything that is not understood ends up in
    the host or path so that validation and the features can look at it.
    """
    scheme = ""
    rest = text
    match = _SCHEME_RE.match(text)
    if match:
        name = match.group(1).lower()
        after = text[match.end() :]
        if name in _WEB_SCHEMES:
            scheme, rest = name, after.lstrip("/\\")
        elif after.startswith("//"):
            scheme, rest = name, after[2:]
        elif name in config.NON_WEB_SCHEMES:
            return ParsedURL(name, "", "", "", "", "", "")
        # Otherwise the colon belongs to "host:port" or "user:password@host" typed without a scheme.

    end = _AUTHORITY_END_RE.search(rest)
    authority, tail = (rest[: end.start()], rest[end.start() :]) if end else (rest, "")
    userinfo, _, hostport = authority.rpartition("@")

    host, port = hostport, ""
    if hostport.startswith("["):
        close = hostport.find("]")
        if close == -1:
            host = hostport[1:]
        else:
            host = hostport[1:close]
            remainder = hostport[close + 1 :]
            if remainder.startswith(":"):
                port = remainder[1:]
    else:
        head, colon, last = hostport.rpartition(":")
        if colon and ":" not in head and (last == "" or (last.isascii() and last.isdigit())):
            host, port = head, last

    if "%" in host:
        host = unquote(host, errors="replace")
    if not host.isascii():
        host = host.translate(_IDNA_DOTS)  # browsers read these as the dot between labels
    host = host.lower().rstrip(".")

    path, query, fragment = tail, "", ""
    hash_at = path.find("#")
    if hash_at != -1:
        path, fragment = path[:hash_at], path[hash_at + 1 :]
    question_at = path.find("?")
    if question_at != -1:
        path, query = path[:question_at], path[question_at + 1 :]
    return ParsedURL(scheme, userinfo, host, port, path, query, fragment)


def is_ipv6_host(host: str) -> bool:
    """True when ``host`` is an IPv6 literal (given without the square brackets)."""
    if ":" not in host:
        return False
    try:
        ipaddress.IPv6Address(host.partition("%")[0])
    except ValueError:
        return False
    return True


def is_ipv4_host(host: str) -> bool:
    """True when a browser would read ``host`` as an IPv4 address.

    Besides dotted decimal (``192.168.0.1``) this covers the obfuscated spellings browsers accept:
    one to four numeric parts in decimal, octal or hexadecimal (``0xC0A80001``, ``3232235521``,
    ``0300.0250.0.1``).
    """
    parts = host.split(".")
    return 1 <= len(parts) <= 4 and all(_IPV4_PART_RE.match(part) for part in parts)


def is_ip_host(host: str) -> bool:
    """True when ``host`` is an IPv4 or IPv6 address rather than a domain name."""
    return bool(host) and (is_ipv4_host(host) or is_ipv6_host(host))


@lru_cache(maxsize=131072)
def split_host(host: str) -> tuple[str, str, str]:
    """Split a host into ``(subdomain, domain, suffix)`` using ICANN public suffixes only.

    IP addresses and hosts without a known suffix come back as ``("", host, "")``.
    """
    if not host or is_ip_host(host):
        return "", host, ""
    result = _EXTRACT(host)
    if not result.suffix or not result.domain:
        return "", host, ""
    return result.subdomain, result.domain, result.suffix


def host_registered_domain(host: str) -> str:
    """Registered domain of a host: ``a.b.example.co.uk`` -> ``example.co.uk``; IPs are returned as is."""
    _, domain, suffix = split_host(host)
    return f"{domain}.{suffix}" if suffix else domain


@lru_cache(maxsize=131072)
def read_host(host: str) -> tuple[str, str, str]:
    """``(subdomain, domain, suffix)`` as the model reads a host (v1.5): like :func:`split_host`, but an
    ending that is sold as a domain name counts as an ending: ``shop.firm.uk.com`` is ``("shop", "firm",
    "uk.com")``. The ending itself (``uk.com``) is read as the site it is."""
    subdomain, domain, suffix = split_host(host)
    if subdomain and f"{domain}.{suffix}" in config.SOLD_ENDINGS:
        rest, _, bought = subdomain.rpartition(".")
        return rest, bought, f"{domain}.{suffix}"
    return subdomain, domain, suffix


def site_domain(host: str) -> str:
    """The domain that the owner of a host registered or bought: ``shop.firm.uk.com`` -> ``firm.uk.com``.

    What the reasons name and what the reference list is asked for. The tables are grouped by
    :func:`host_registered_domain`, which v1.5 left alone so that no row changes its split."""
    _, domain, suffix = read_host(host)
    return f"{domain}.{suffix}" if suffix else domain


def registered_domain(text: str) -> str:
    """Registered domain of a URL string. Used to group URLs so a domain never spans two splits."""
    return host_registered_domain(parse_url(text.strip()).host)


# --------------------------------------------------------------------------------------------------
# Normalisation (removes the dataset shortcuts found in Phase 1; see docs/DATA_CARD.md)
# --------------------------------------------------------------------------------------------------


def strip_www(host: str) -> str:
    """Remove leading ``www.`` labels that prefix a real domain (``www.co.uk`` keeps its ``www``).

    Repeated prefixes are all removed so that normalising twice changes nothing.
    """
    while host.startswith("www."):
        subdomain = split_host(host)[0]
        if subdomain != "www" and not subdomain.startswith("www."):
            break
        host = host[4:]
    return host


def canonical_string(parsed: ParsedURL) -> str:
    """Build the canonical text of a parsed URL.

    Dropped: the scheme, a leading ``www.``, a lone root slash and the fragment.
    """
    return _canonical(parsed, strip_www(parsed.host))


def _canonical(parsed: ParsedURL, host: str) -> str:
    """The canonical text of ``parsed`` with ``host`` (already without ``www.``) in place of its host."""
    if ":" in host:
        host = f"[{host}]"
    authority = f"{parsed.userinfo}@{host}" if parsed.userinfo else host
    if parsed.port:
        authority += ":" + parsed.port
    tail = parsed.path
    if parsed.query:
        tail += "?" + parsed.query
    return authority if tail == "/" else authority + tail


def normalise_url(text: str) -> str:
    """Canonical form used for training and prediction alike.

    In the primary training data every legitimate URL is ``https://www.<host>`` with nothing after
    it, so the scheme, the ``www.`` prefix and a lone trailing slash would let a model separate the
    classes without learning anything real. Fragments (``#...``) appear in 740 phishing URLs but in
    only 24 legitimate ones, although real legitimate links use them all the time. All four are
    removed here, in one place, for every URL the model sees (docs/DATA_CARD.md, shortcut check).
    """
    return canonical_string(parse_url(text))


# --------------------------------------------------------------------------------------------------
# Validation
# --------------------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Validation:
    """Outcome of :func:`validate_url`."""

    ok: bool
    url: str  # cleaned text (stripped and re-fanged) when ok, "" otherwise
    code: str  # "" when ok, otherwise a short machine-readable reason
    message: str  # "" when ok, otherwise a plain-English explanation


_CONTROL_RE = re.compile(r"[\x00-\x08\x0e-\x1f\x7f-\x9f]")
_SPACE_RE = re.compile(r"\s")
# Zero-width and text-direction characters: invisible, never valid in a URL, used for spoofing.
_INVISIBLE_RE = re.compile("[­؜​‎‏‪-‮⁠-⁤⁦-⁩﻿]")
# ASCII characters that cannot be part of a host name (letters, digits, "-", ".", "_" and ":" can).
_HOST_BAD_RE = re.compile(r"[\x00-\x2c\x2f\x3b-\x40\x5b-\x5e\x60\x7b-\x7f]")

_REFANG_SCHEME_RE = re.compile(r"\Ah(?:xx|XX)p(s?)", re.IGNORECASE)
_REFANG_DOT_RE = re.compile(r"\[\.\]|\(\.\)|\[dot\]|\(dot\)", re.IGNORECASE)

_MESSAGES = {
    "not_a_string": "The input must be text.",
    "empty": "No URL was given.",
    "too_long": f"The URL is too long to analyse (more than {config.MAX_URL_LENGTH:,} characters).",
    "control_characters": "The URL contains control characters, which are never valid in a URL.",
    "whitespace": "The URL contains spaces or line breaks. Paste a single URL without spaces.",
    "invisible_characters": (
        "The URL contains invisible or text-direction characters. They are never valid in a URL and are "
        "a known spoofing trick, so treat this link as suspicious."
    ),
    "unsupported_scheme": "Only http and https URLs can be analysed (this one starts with '{scheme}:').",
    "no_host": "The URL has no host name.",
    "invalid_host": "The host name contains characters that cannot appear in a web address.",
    "not_a_url": "This does not look like a URL: there is no domain name or IP address.",
}


def refang(text: str) -> str:
    """Undo the usual "defanging" of URLs in security reports (``hxxp://evil[.]com`` -> ``http://evil.com``)."""
    if "[" not in text and "(" not in text and text[:4].lower() != "hxxp":
        return text
    text = _REFANG_SCHEME_RE.sub(r"http\1", text)
    text = text.replace("[://]", "://").replace("[:]", ":")
    return _REFANG_DOT_RE.sub(".", text)


def _invalid(code: str, **details: str) -> Validation:
    return Validation(False, "", code, _MESSAGES[code].format(**details))


def validate_url(raw: object) -> Validation:
    """Check that ``raw`` is something the detector can analyse and return the cleaned text.

    This is the single gate used both when cleaning the training data and in ``predict``. It never
    raises: every problem is reported through ``code`` and ``message``.
    """
    if not isinstance(raw, str):
        return _invalid("not_a_string")
    text = raw.strip()
    if not text:
        return _invalid("empty")
    if len(text) > config.MAX_URL_LENGTH:
        return _invalid("too_long")
    if _CONTROL_RE.search(text):
        return _invalid("control_characters")
    if _SPACE_RE.search(text):
        return _invalid("whitespace")
    if _INVISIBLE_RE.search(text):
        return _invalid("invisible_characters")

    text = refang(text)
    parsed = parse_url(text)
    if parsed.scheme not in ("", *_WEB_SCHEMES):
        return _invalid("unsupported_scheme", scheme=parsed.scheme)
    host = parsed.host
    if not host:
        return _invalid("no_host")
    ipv6 = is_ipv6_host(host)
    if _HOST_BAD_RE.search(host) or host.startswith(".") or ".." in host or (":" in host and not ipv6):
        return _invalid("invalid_host")
    if parsed.port and not (parsed.port.isascii() and parsed.port.isdigit()):
        return _invalid("invalid_host")
    if not parsed.scheme and "." not in host and not ipv6:
        return _invalid("not_a_url")
    return Validation(True, text, "", "")


# --------------------------------------------------------------------------------------------------
# Hand-crafted features
# --------------------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class FeatureSpec:
    """Name, meaning and plain-English wording of one numeric feature.

    ``high`` is used when the feature is present or above the training average, ``low`` when it is
    below, and ``zero`` (when given) when the value is exactly 0. ``{value}`` and ``{percent}`` are
    filled in by :mod:`phishguard.explain`. Features sharing a ``topic`` describe the same aspect of
    the URL and are reported as one reason.

    The three sentences state a fact and nothing else. ``leans`` says how a reader takes the ``high``
    sentence: +1 as a warning sign (the usual case), -1 as reassuring; ``low`` and ``zero`` are taken
    the other way. ``note`` is a judgement that may follow ``high`` (", which hides the destination");
    it is only added when the model agrees that the fact raises the risk. When the model reads a fact
    against the reader's expectation, :mod:`phishguard.explain` says so in words (v1.1, Phase E).
    """

    name: str
    group: str
    topic: str
    description: str
    high: str
    low: str
    zero: str = ""
    leans: int = 1
    note: str = ""


FEATURE_SPECS: tuple[FeatureSpec, ...] = (
    # ---- length
    FeatureSpec("url_length", "length", "url_size", "Characters in the URL (scheme and www. not counted)",
                "The URL is long ({value} characters)", "The URL is short ({value} characters)"),
    FeatureSpec("host_length", "length", "host_size", "Characters in the host name",
                "The host name is long ({value} characters)", "The host name is short ({value} characters)"),
    FeatureSpec("domain_length", "length", "host_size", "Characters in the registered domain name, without its ending",
                "The domain name itself is long ({value} characters)", "The domain name itself is short ({value} characters)"),
    FeatureSpec("path_length", "length", "path", "Characters in the path",
                "The path is long ({value} characters)", "The path is short ({value} characters)",
                "Nothing follows the host name (no path)"),
    FeatureSpec("query_length", "length", "query", "Characters in the query string",
                "The query string is long ({value} characters)", "The query string is short ({value} characters)",
                "There is no query string"),
    FeatureSpec("longest_token_length", "length", "url_size", "Length of the longest unbroken run of letters and digits",
                "Contains a long unbroken string of {value} letters or digits", "Its longest word is short ({value} characters)"),
    # ---- counts
    FeatureSpec("n_dots", "counts", "dots", "Number of dots",
                "Contains many dots ({value})", "Contains few dots ({value})"),
    FeatureSpec("n_hyphens", "counts", "hyphens", "Number of hyphens",
                "Contains {value} hyphen(s)", "Contains few hyphens ({value})", "Contains no hyphens"),
    FeatureSpec("n_underscores", "counts", "underscores", "Number of underscores",
                "Contains {value} underscore(s)", "Contains few underscores ({value})", "Contains no underscores"),
    FeatureSpec("n_slashes", "counts", "path", "Number of slashes after the host",
                "Has many slashes ({value})", "Has few slashes ({value})", "Has no slashes after the host"),
    FeatureSpec("n_question_marks", "counts", "query", "Number of question marks",
                "Contains {value} question mark(s)", "Contains few question marks ({value})", "Contains no '?'"),
    FeatureSpec("n_equals", "counts", "query", "Number of '=' signs",
                "Contains {value} '=' sign(s), i.e. parameters", "Contains few '=' signs ({value})", "Contains no '=' parameters"),
    FeatureSpec("n_ampersands", "counts", "query", "Number of '&' separators",
                "Contains {value} '&' separator(s)", "Contains few '&' separators ({value})", "Contains no '&'"),
    FeatureSpec("n_at", "counts", "at_sign", "Number of '@' characters",
                "Contains '@'", "Contains no '@'", "Contains no '@'", note=", which can hide the real destination"),
    FeatureSpec("n_percent", "counts", "encoding", "Number of '%' characters (percent-encoding)",
                "Contains {value} percent-encoded character(s)", "Contains little percent-encoding ({value})", "Contains no percent-encoding"),
    FeatureSpec("n_tildes", "counts", "tilde", "Number of '~' characters",
                "Contains '~'", "Contains no '~'", "Contains no '~'"),
    # Digits and the share of letters describe one thing, what the URL is made of: topic "characters".
    FeatureSpec("n_digits", "counts", "characters", "Number of digits",
                "Contains many digits ({value})", "Contains few digits ({value})", "Contains no digits"),
    FeatureSpec("n_letters", "counts", "url_size", "Number of letters",
                "Contains many letters ({value})", "Contains few letters ({value})"),
    FeatureSpec("n_other_special", "counts", "punctuation", "Number of other punctuation characters",
                "Contains {value} unusual punctuation character(s)", "Contains little unusual punctuation ({value})", "Contains no unusual punctuation"),
    FeatureSpec("digit_ratio", "counts", "characters", "Share of characters that are digits",
                "A large share of the URL is digits ({percent}%)", "Few of its characters are digits ({percent}%)", "Contains no digits"),
    FeatureSpec("letter_ratio", "counts", "characters", "Share of characters that are letters",
                "Almost entirely made of letters ({percent}%)", "A small share of the URL is letters ({percent}%)", leans=-1),
    FeatureSpec("host_n_hyphens", "counts", "hyphens", "Number of hyphens in the host name",
                "The host name contains {value} hyphen(s)", "The host name has few hyphens ({value})", "The host name has no hyphens"),
    FeatureSpec("host_n_digits", "counts", "characters", "Number of digits in the host name",
                "The host name contains {value} digit(s)", "The host name has few digits ({value})", "The host name has no digits"),
    # ---- host
    FeatureSpec("host_is_ip", "host", "ip_host", "Host is an IP address instead of a domain name",
                "Uses a raw IP address instead of a domain name", "Uses a domain name, not a raw IP address"),
    FeatureSpec("n_subdomains", "host", "subdomains", "Number of subdomain levels in front of the registered domain",
                "Has {value} subdomain level(s) in front of the registered domain", "Has few subdomain levels ({value})", "Has no subdomain"),
    # v1.2: a name in another alphabet is a fact, not a trick. The reasons say which alphabet, and call
    # a name a look-alike only when it mixes alphabets or imitates Latin letters (explain.name_sentence).
    FeatureSpec("has_punycode", "host", "punycode",
                "Host has a label in another alphabet or with accented letters (sent as punycode, 'xn--'; typed either way)",
                "The host name is written in another alphabet or with accented letters",
                "The host name uses only plain Latin letters, digits and hyphens"),
    FeatureSpec("has_non_ascii", "host", "non_ascii", "Non-ASCII characters after the host name (path, query or user part)",
                "Contains non-ASCII characters after the host name", "Uses only plain ASCII characters after the host name"),
    FeatureSpec("has_port", "host", "port", "An explicit port number is given",
                "Specifies a port number", "Does not specify a port number", note=", which ordinary sites rarely do"),
    FeatureSpec("is_hosting_platform", "host", "hosting_platform", "Host is a platform where anyone can publish pages (user-content list or private public suffix)",
                "Hosted on a platform where anyone can publish pages", "Not hosted on a platform where anyone can publish pages"),
    # ---- tricks
    FeatureSpec("has_userinfo", "tricks", "at_sign", "Text before an '@' in the host part",
                "Has text before an '@' in the host part", "Has no 'user@' part before the host",
                note=", which hides the real destination"),
    FeatureSpec("double_slash_in_path", "tricks", "double_slash", "'//' inside the path",
                "Contains '//' inside the path", "Has no '//' inside the path"),
    FeatureSpec("http_token", "tricks", "embedded_http", "'http' inside the host, path or query",
                "Contains 'http' inside the host or path, i.e. an embedded address", "Does not embed another 'http' address"),
    # v1.3: both look-alike features of the host also fire without a brand, for a name that mixes
    # alphabets and for one that reads as a widely used site's name through look-alike characters.
    # The reasons say which of the three it is (explain.py).
    FeatureSpec("brand_in_subdomain", "tricks", "brand", "A brand name in the subdomain of a domain that is not the brand's",
                "A well-known brand name appears in the subdomain, but the site belongs to a different domain", "No brand name is used in the subdomain"),
    FeatureSpec("brand_in_domain", "tricks", "brand", "The registered domain imitates a brand without being its official domain",
                "The domain name imitates a well-known brand without being its official domain", "The domain name does not imitate a known brand"),
    FeatureSpec("brand_in_path", "tricks", "brand_path", "A brand name in the path of a domain that is not the brand's",
                "A well-known brand name appears in the path of an unrelated domain", "No brand name appears in the path"),
    FeatureSpec("is_shortener", "tricks", "shortener", "Host is a link-shortening service",
                "Uses a link-shortening service", "Does not use a link shortener", note=", which hides the destination"),
    FeatureSpec("email_in_url", "tricks", "email", "An e-mail address appears in the path, query or fragment",
                "Contains an e-mail address", "Contains no e-mail address"),
    # ---- words. The two counts and the v1.1 feature "sign-in words where nothing vouches" share one
    # topic: they describe the same words, and only their net effect is a reason.
    FeatureSpec("n_suspicious_words_host", "words", "sign_in_words", "Sign-in or account words (login, verify, secure, ...) in the host name",
                "The host name contains {value} sign-in or account word(s), such as login, verify or secure",
                "The host name contains few sign-in or account words ({value})", "The host name contains no sign-in or account words"),
    FeatureSpec("n_suspicious_words_path", "words", "sign_in_words", "Sign-in or account words (login, verify, billing, ...) in the path or query",
                "The path contains {value} sign-in or account word(s), such as login, verify or billing",
                "The path contains few sign-in or account words ({value})", "The path contains no sign-in or account words"),
    # ---- randomness
    FeatureSpec("host_entropy", "randomness", "host_randomness", "Shannon entropy of the host name (bits per character)",
                "The host name uses an unusually wide mix of characters", "The host name uses a narrow mix of characters"),
    FeatureSpec("path_entropy", "randomness", "path", "Shannon entropy of the path and query (bits per character)",
                "The part after the host uses a wide mix of characters", "The part after the host uses a narrow mix of characters",
                "Nothing follows the host name (no path)"),
    FeatureSpec("consonant_vowel_ratio", "randomness", "host_randomness", "Consonants per vowel in the host name",
                "The host name has few vowels", "The host name reads like ordinary words", note=", so it looks machine-generated"),
    FeatureSpec("longest_digit_run", "randomness", "characters", "Longest run of consecutive digits",
                "Contains a run of {value} digit(s)", "Its longest run of digits is short ({value})", "Contains no digits"),
    FeatureSpec("path_depth", "randomness", "path", "Number of folders in the path",
                "The path is {value} level(s) deep", "The path is shallow ({value} level(s))", "Nothing follows the host name (no path)"),
    FeatureSpec("uppercase_ratio", "randomness", "case", "Share of upper-case letters in the path and query",
                "Mixes upper- and lower-case letters in the path ({percent}% upper case)", "The path is almost entirely lower case"),
    # ---- v1.1: typosquats, reputation of the registered domain, sign-in words nobody vouches for
    # v1.3: the feature holds one fact, "a look-alike spelling of a well-known name", made in one of
    # three ways (features.host_spelling); explain.py words the reason for the way it was made.
    FeatureSpec("brand_typo", "tricks", "brand",
                "A name in the host is a look-alike spelling of a well-known name: one typing error away from a brand, "
                "written with look-alike characters, or mixing two alphabets",
                "A name in the host is a look-alike spelling of a well-known name", "No name in the host is a look-alike spelling of a well-known name"),
    # Only the main host and the sign-in hosts of a popular domain earn a tier. Any other subdomain
    # could be a tenant of a platform that nobody has listed, so it earns none (decision D-059).
    *(
        FeatureSpec(
            f"popular_main_{tier}", "reputation", "popularity",
            f"Registered domain is among the {label} most used, the URL is on its main or sign-in host, and nothing speaks against counting that",
            "The site is widely used", "The site is not among the widely used ones", leans=-1,
        )
        for tier, label in (("1k", "1,000"), ("10k", "10,000"), ("100k", "100,000"))
    ),
    FeatureSpec("sign_in_words_unvouched", "words", "sign_in_words",
                "Sign-in or account words in a URL on a domain that is not widely used, or where something speaks against counting its popularity",
                "Contains {value} sign-in or account word(s) on an address that is not known to belong to a widely used site",
                "Sign-in or account words are not held against this address", "Sign-in or account words are not held against this address"),
)

FEATURE_NAMES: tuple[str, ...] = tuple(spec.name for spec in FEATURE_SPECS)
POPULARITY_FEATURES: tuple[str, ...] = tuple(name for name in FEATURE_NAMES if name.startswith("popular_"))
SPEC_BY_NAME: dict[str, FeatureSpec] = {spec.name: spec for spec in FEATURE_SPECS}

_TOKEN_RE = re.compile(r"[^\W_]+")
#: Stands for the labels that a tenant of a user-content platform chose, in the text that the n-grams
#: read (v1.3): ``some-blog.blogspot.com`` is read as ``*.blogspot.com``. A tenant picks any name for
#: free, so the name must not be read as the name of a site. The mark cannot occur in a host.
TENANT_MASK = "*"
_DIGIT_RUN_RE = re.compile(r"[0-9]+")
_EMAIL_RE = re.compile(r"[A-Za-z0-9._+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}")
_COUNTED_PUNCTUATION = ".-_/?=&@%~"

_LONG_BRAND_RE = re.compile(
    "|".join(
        sorted(
            (re.escape(brand) for brand in config.BRANDS if len(brand) >= config.BRAND_SUBSTRING_MIN_LENGTH and brand not in config.ORDINARY_WORD_BRANDS),
            key=len,
            reverse=True,
        )
    )
)

# Letters of other alphabets that look like Latin letters (the classic homograph set).
_CONFUSABLES = str.maketrans(
    {
        "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
        "і": "i", "ѕ": "s", "ј": "j", "ԁ": "d", "һ": "h", "ӏ": "l", "к": "k",
        "м": "m", "т": "t", "в": "b", "н": "h", "ԛ": "q", "ԝ": "w", "ɡ": "g",
        "ο": "o", "α": "a", "ν": "v", "ρ": "p", "τ": "t", "ι": "i", "κ": "k",
        "ε": "e", "υ": "u", "χ": "x", "ı": "i", "ł": "l", "ø": "o", "đ": "d",
    }
)
# Digits and signs that are used in place of letters ("paypa1", "g00gle"); "1" is tried as l and as i.
_DIGITS_AS_LETTERS_L = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b"})
_DIGITS_AS_LETTERS_I = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b"})


def shannon_entropy(text: str) -> float:
    """Shannon entropy of the characters of ``text`` in bits per character (0.0 for an empty string)."""
    if not text:
        return 0.0
    total = len(text)
    return abs(-sum((count / total) * math.log2(count / total) for count in Counter(text).values()))


def is_hosting_platform(host: str) -> bool:
    """True when anyone can publish under ``host``: a user-content platform or a link shortener.

    v1.0 looked only at the private section of the public suffix list (``web.app``, ``github.io``).
    Since v1.1 the answer comes from ``hosting.py``, which adds a documented list of platforms and
    single hosts (``sites.google.com``, ``weebly.com``, ...) and leaves out official government
    services that the suffix list also contains.
    """
    return hosting.is_user_content(host)


def _brand_hits(text: str) -> set[str]:
    """Brand names in lower-case ``text``: long names anywhere, short names and names that are ordinary
    words (``config.ORDINARY_WORD_BRANDS``) only as whole words."""
    hits = set(_LONG_BRAND_RE.findall(text))
    for token in _TOKEN_RE.findall(text):
        if token in config.BRANDS:
            hits.add(token)
    return hits


# Official names of at least six letters, each with one brand that owns it ("steampowered" -> steam).
# A host that only *reads* like one of them after folding look-alike characters is an impostor.
_OFFICIAL_NAMES: dict[str, str] = {
    name: brand for brand, names in sorted(config.BRANDS.items()) for name in sorted(names) if len(name) >= 6
}
_ALL_OFFICIAL_NAMES: frozenset[str] = frozenset().union(*config.BRANDS.values())
# Letter pairs that imitate one letter: "rnicrosoft", "steampovvered".
_PAIRS_AS_LETTERS: tuple[tuple[str, str], ...] = (("rn", "m"), ("vv", "w"))
_BRANDS_BY_LENGTH: dict[int, tuple[str, ...]] = {}
for _brand in sorted(config.BRANDS):
    _BRANDS_BY_LENGTH.setdefault(len(_brand), ())
    _BRANDS_BY_LENGTH[len(_brand)] += (_brand,)


def _one_edit_apart(a: str, b: str) -> bool:
    """True when ``a`` becomes ``b`` by adding, dropping or replacing one letter or swapping two neighbours."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        differ = [index for index in range(len(a)) if a[index] != b[index]]
        if len(differ) == 1:
            return True
        return len(differ) == 2 and differ[1] == differ[0] + 1 and a[differ[0]] == b[differ[1]] and a[differ[1]] == b[differ[0]]
    short, long = (a, b) if len(a) < len(b) else (b, a)
    index = 0
    while index < len(short) and short[index] == long[index]:
        index += 1
    return short[index:] == long[index + 1 :]


def _doubles_a_letter(word: str, brand: str) -> bool:
    """True when ``word`` is ``brand`` with one of its letters written twice (``chasse``, ``ebaay``)."""
    if len(word) != len(brand) + 1:
        return False
    return any(word == brand[: index + 1] + brand[index] + brand[index + 1 :] for index in range(len(brand)))


@lru_cache(maxsize=131072)
def _typosquat_of(word: str) -> str:
    """The brand that one word of a host name is a single typing error away from, or ``""``.

    Only a word in plain letters and digits can be a typing error (v1.3): a brand written with a
    letter of another alphabet is read, not mistyped (:func:`host_spelling` calls it "reads as").
    """
    if not word.isascii() or word in config.BRANDS or word in _ALL_OFFICIAL_NAMES or word in config.BRAND_TYPO_STOPLIST:
        return ""
    for length in (len(word) - 1, len(word), len(word) + 1):
        for brand in _BRANDS_BY_LENGTH.get(length, ()):
            if length >= config.BRAND_TYPO_MIN_LENGTH:
                if _one_edit_apart(word, brand):
                    return brand
            elif length >= config.BRAND_TYPO_MIN_SHORT_LENGTH and _doubles_a_letter(word, brand):
                return brand
    return ""


def _is_typosquat_word(word: str) -> bool:
    """True when one word of a host name is a brand name with a single typing error."""
    return bool(_typosquat_of(word))


def _has_typosquat(part: str) -> bool:
    """True when a word of ``part`` (a subdomain or a domain name, lower case) is a typosquat."""
    return any(_is_typosquat_word(word) for word in _TOKEN_RE.findall(part))


def _decode_punycode(text: str) -> str:
    """Decode every ``xn--`` label of a host; labels that cannot be decoded are left unchanged."""
    labels = []
    for label in text.split("."):
        if label.startswith("xn--"):
            try:
                label = label[4:].encode("ascii").decode("punycode")
            except ValueError:  # UnicodeError is a ValueError: not valid punycode
                pass
        labels.append(label)
    return ".".join(labels)


def _host_brand_hits(part: str) -> set[str]:
    """Brand names in a host part, also seen through look-alike characters and digit swaps."""
    hits = _brand_hits(part)
    pairs = [(pair, letter) for pair, letter in _PAIRS_AS_LETTERS if pair in part]
    if part.isascii() and "xn--" not in part and not any(map(str.isdigit, part)) and not pairs:
        return hits
    folded = unicodedata.normalize("NFKD", _decode_punycode(part)).translate(_CONFUSABLES)
    folded = "".join(char for char in folded if not unicodedata.combining(char)).lower()
    variants = {folded, folded.translate(_DIGITS_AS_LETTERS_L), folded.translate(_DIGITS_AS_LETTERS_I)}
    for pair, letter in _PAIRS_AS_LETTERS:
        variants |= {variant.replace(pair, letter) for variant in variants}
    own_words = set(_TOKEN_RE.findall(part))
    for variant in variants:
        hits |= _brand_hits(variant)
        # "steampovvered" reads as the official name "steampowered" without being it
        hits |= {_OFFICIAL_NAMES[word] for word in _TOKEN_RE.findall(variant) if word in _OFFICIAL_NAMES and word not in own_words}
    return hits


def _strip_accents(text: str) -> str:
    """``text`` without its accents (``société`` -> ``societe``)."""
    if text.isascii():
        return text
    return "".join(char for char in unicodedata.normalize("NFKD", text) if not unicodedata.combining(char))


def _reads_as_popular(part: str, names: frozenset[str]) -> bool:
    """True when a word of ``part`` (a subdomain or a domain name as it is written, lower case) reads
    as one of ``names`` once look-alike characters are undone: letters of other alphabets that look
    like Latin letters, digits used as letters, and the pairs ``rn`` and ``vv`` (v1.3).

    ``names`` are the names of widely used sites (``PopularDomains.imitable_names``). Dropping an
    accent alone does not count: a name with accents is a fact, not a trick (decision D-076), and
    measured on 6,334 legitimate home pages with such names it would fire on 32 of them.
    """
    return _reads_as(part, names) != ""


def _reads_as(part: str, names: frozenset[str]) -> str:
    """The name of ``names`` that a word of ``part`` reads as once look-alike characters are undone,
    or ``""`` (see :func:`_reads_as_popular`). The first in alphabetical order when there are several."""
    if not names or not part:
        return ""
    plain = _strip_accents(part)
    if plain.isascii() and not any(map(str.isdigit, plain)) and not any(pair in plain for pair, _ in _PAIRS_AS_LETTERS):
        return ""  # nothing that could be undone
    own_words = set(_TOKEN_RE.findall(plain))
    folded = plain.translate(_CONFUSABLES)
    variants = {folded, folded.translate(_DIGITS_AS_LETTERS_L), folded.translate(_DIGITS_AS_LETTERS_I)}
    for pair, letter in _PAIRS_AS_LETTERS:
        variants |= {variant.replace(pair, letter) for variant in variants}
    variants.discard(plain)
    found = {word for variant in variants for word in _TOKEN_RE.findall(variant) if word in names and word not in own_words}
    return min(found) if found else ""


@dataclass(frozen=True, slots=True)
class Spelling:
    """What makes a host a look-alike spelling of a well-known name: the fact behind ``brand_typo``."""

    kind: str  # "reads_as": look-alike characters; "mixed": two alphabets in one label; "typo": one typing error
    word: str  # the label or word as it is written
    name: str  # the brand or widely used name that it reads as or is one error away from ("" for "mixed")


def _label_spelling(shown: str, wire: str, domain: str, names: frozenset[str], latin_ending: bool, by_list: bool) -> Spelling | None:
    """The look-alike spelling in one label of a host, if there is one.

    ``shown`` is the label as it is written, ``wire`` as it is sent, ``domain`` the label of the
    registered domain (a brand's own domain may carry its name). ``by_list`` is False for the label
    of a registered domain that is widely used itself: such a name is a site in its own right and
    imitates nothing by how it reads; mixing alphabets stays a fact about it.
    """
    if by_list:
        through = sorted(brand for brand in _host_brand_hits(wire) - _brand_hits(wire) if domain not in config.BRANDS[brand])
        if through:
            return Spelling("reads_as", shown, through[0])  # "paypa1", "rnicrosoft", a brand with a foreign letter
        name = _reads_as(shown, names)
        if name:
            return Spelling("reads_as", shown, name)  # the same trick with a widely used name that is on no brand list
    if idn.is_lookalike_label(shown, latin_ending):
        return Spelling("mixed", shown, "")
    if by_list:
        for word in _TOKEN_RE.findall(shown):
            brand = _typosquat_of(word)
            if brand:
                return Spelling("typo", word, brand)
    return None


def _spelling(host: str, popular: reputation.PopularDomains | None) -> Spelling | None:
    """The look-alike spelling in a host (as the model reads it: wire spelling, no ``www.``), if any.

    Labels in front of the registered domain are read first, then the domain's own label. The
    public suffix is never read.
    """
    subdomain, domain, suffix = read_host(host)
    registered = f"{domain}.{suffix}" if suffix else domain
    owner = "" if suffix in config.SOLD_ENDINGS else domain
    known_site = popular is not None and reputation.tier_of(popular.rank(registered)) is not None
    shown_host = idn.to_shown(host) if "xn--" in host else host
    latin_ending = shown_host.rsplit(".", 1)[-1].isascii()
    names = popular.imitable_names if popular is not None else frozenset()
    labels = [(label, True) for label in subdomain.split(".")] if subdomain else []
    labels.append((domain, not known_site))
    for wire, by_list in labels:
        shown = idn.to_shown(wire) if wire.startswith("xn--") else wire
        found = _label_spelling(shown, wire, owner, names, latin_ending, by_list)
        if found is not None:
            return found
    return None


def host_spelling(text: str, popular: reputation.PopularDomains | None = None) -> Spelling | None:
    """What makes the host of the URL ``text`` a look-alike spelling of a well-known name, or None.

    This is the fact that the feature ``brand_typo`` holds (v1.3): a word one typing error away from
    a brand, a word that reads as a brand or as a widely used name once look-alike characters are
    undone (letters of other alphabets, digits used as letters, ``rn`` and ``vv``), or a label that
    mixes alphabets. The reasons use it to say which of the three it is. Nothing is looked up online.
    """
    host = strip_www(_reading(parse_url(refang(text.strip()))).host)
    if not host or is_ip_host(host):
        return None
    return _spelling(host, popular)


def _longest_word(text: str) -> int:
    """Length of the longest unbroken run of letters and digits. A mark that belongs to a letter (a
    Thai tone mark, an Indic vowel sign) is part of the word it stands in (v1.3: such a mark used to
    end the word, so the longest word of a Thai name came out as a few characters)."""
    if text.isascii():
        return max(map(len, _TOKEN_RE.findall(text)), default=0)
    longest = run = 0
    for char in text:
        if char != "_" and (char.isalnum() or unicodedata.category(char)[0] == "M"):
            run += 1
            longest = max(longest, run)
        else:
            run = 0
    return longest


def _is_impostor(hits: set[str], domain_label: str) -> int:
    """1 when a brand is named but the registered domain is not one of that brand's own."""
    return int(any(domain_label not in config.BRANDS[brand] for brand in hits))


def _suspicious_words(text: str) -> int:
    return sum(1 for word in config.SUSPICIOUS_WORDS if word in text)


def _count_letters(text: str) -> int:
    """Letters of ``text``. A mark that belongs to a letter (a Thai tone mark, an Indic vowel sign)
    counts as part of the writing, not as punctuation."""
    if text.isascii():
        return sum(map(str.isalpha, text))
    return sum(1 for char in text if char.isalpha() or unicodedata.category(char)[0] == "M")


def _latin_letters(text: str) -> list[str]:
    """The letters a to z of ``text``, an accented letter counted as its base letter (ü as u)."""
    if not text.isascii():
        text = unicodedata.normalize("NFKD", text)
    return [char for char in text if "a" <= char <= "z"]


def _reading(parsed: ParsedURL) -> ParsedURL:
    """The URL as the model reads its host (v1.2): one site, one name.

    * A host typed in its own alphabet is read in its wire spelling (``сайт.рф`` as
      ``xn--80aswg.xn--p1ai``), so that both spellings of a name are one address.
    * A host of a platform that serves the same pages under several registered domains is read under
      the main one (``some-blog.blogspot.cz`` as ``some-blog.blogspot.com``).
    """
    host = parsed.host
    if not host.isascii():
        host = idn.to_wire(host)
    host = hosting.canonical_host(host)
    return parsed if host == parsed.host else replace(parsed, host=host)


def read_address(text: str) -> str:
    """The normalised URL as every feature except the n-grams reads it (v1.3).

    The host is in its wire spelling and under the main domain of its platform, as in ``url_norm``,
    but the labels that a tenant chose are in place: ``url_norm`` holds ``TENANT_MASK`` for them.
    For an address without a tenant the two are the same text. The reasons use it to say what the
    address holds.
    """
    parsed = _reading(parse_url(refang(text.strip())))
    return _canonical(parsed, strip_www(parsed.host))


def _feature_values(
    text: str, popular: reputation.PopularDomains | None = None
) -> tuple[str, str, dict[str, float]]:
    """Return ``(normalised URL, top-level domain, {feature name: value})`` for one URL string.

    ``popular`` is the list of widely used registered domains; without it no URL is vouched for.
    The normalised URL (the text of the n-grams), the top-level domain and every yes-or-no fact are
    read from the wire spelling of the host. Lengths, counts and randomness are read from the host
    as its name is written (``shown``): the two hyphens and the digits of a punycode label are not
    part of the name. (Letting the n-grams read the written name too was tried and withdrawn: a
    trial model did slightly worse on legitimate internationalised names and on validation recall.)

    Since v1.3 the text of the n-grams does not hold the labels that a tenant of a user-content
    platform chose (``TENANT_MASK`` stands for them); every count and every word feature still
    reads the host as it is. And the two look-alike features of the host also fire without a brand:
    for a name that mixes alphabets in one label, and for a name that reads as the name of a widely
    used site once look-alike characters are undone.
    """
    parsed = _reading(parse_url(refang(text.strip())))
    host = strip_www(parsed.host)
    subdomain, domain, suffix = read_host(host)
    # anyone can buy "paypal.uk.com": under an ending that is sold no name is a brand's own (v1.5)
    owner = "" if suffix in config.SOLD_ENDINGS else domain
    is_ip = is_ip_host(host)
    path = "" if parsed.path == "/" and not parsed.query else parsed.path
    query = parsed.query
    tail = f"{path}?{query}" if query else path
    tail_lower = tail.lower()
    canon = _canonical(parsed, host)
    shown, shown_host, shown_subdomain, shown_domain = canon, host, subdomain, domain
    if "xn--" in host:
        shown_host = idn.to_shown(host)
        if shown_host != host:
            shown = _canonical(parsed, shown_host)
            shown_subdomain, shown_domain = idn.to_shown(subdomain), idn.to_shown(domain)
    shown_name = shown_subdomain + shown_domain
    # the text that the n-grams read: without the labels that a tenant of a platform chose (v1.3)
    tenant = "" if is_ip else hosting.tenant_labels(host)
    read = _canonical(parsed, TENANT_MASK + host[len(tenant) :]) if tenant else canon
    length = len(shown)
    safe_length = max(length, 1)

    n_letters = _count_letters(shown)
    n_digits = sum(map(str.isdigit, shown))
    counts = [shown.count(char) for char in _COUNTED_PUNCTUATION]
    n_dots, n_hyphens, n_underscores, n_slashes, n_questions, n_equals, n_ampersands, n_at, n_percent, n_tildes = counts

    name_letters = _latin_letters(shown_name) if not is_ip else []
    vowels = sum(1 for char in name_letters if char in "aeiou")
    tail_letters = sum(map(str.isalpha, tail))

    extras = f"{parsed.path}?{query}#{parsed.fragment}"
    if "%40" in extras:
        extras = extras.replace("%40", "@")

    brand_in_subdomain = _is_impostor(_host_brand_hits(subdomain), owner) if subdomain else 0
    brand_in_domain = _is_impostor(_host_brand_hits(domain), owner) if not is_ip else 0
    # A name that is popular in its own right is a site, not a typosquat; a subdomain never gets that benefit.
    registered = f"{domain}.{suffix}" if suffix else domain
    known_site = popular is not None and reputation.tier_of(popular.rank(registered)) is not None
    # v1.3: a look-alike spelling of a well-known name, however it is made (a typing error in plain
    # letters, look-alike characters, two alphabets in one label)
    brand_typo = int(not is_ip and _spelling(host, popular) is not None)
    if not is_ip and (shown_host != host or popular is not None):
        # v1.3, look-alikes without a brand list: a label that mixes alphabets or is written in Latin
        # twins, and a word that reads as a widely used site's name through look-alike characters
        names = popular.imitable_names if popular is not None else frozenset()
        latin_ending = shown_host.rsplit(".", 1)[-1].isascii()
        if any(idn.is_lookalike_label(label, latin_ending) for label in shown_domain.split(".")) or (
            not known_site and _reads_as_popular(shown_domain, names)
        ):
            brand_in_domain = 1
        if subdomain and (
            any(idn.is_lookalike_label(label, latin_ending) for label in shown_subdomain.split("."))
            or _reads_as_popular(shown_subdomain, names)
        ):
            brand_in_subdomain = 1
    vouched = reputation.vouch(parsed, popular, brand_mismatch=bool(brand_in_subdomain or brand_in_domain or brand_typo))
    words_host = _suspicious_words(host)
    words_path = _suspicious_words(tail_lower) if tail else 0
    shortener = host in config.SHORTENER_DOMAINS or host_registered_domain(host) in config.SHORTENER_DOMAINS
    tiers = dict.fromkeys(POPULARITY_FEATURES, 0)
    if vouched.credit is not None:
        tiers[f"popular_main_{vouched.credit}"] = 1

    values = {
        "url_length": length,
        "host_length": len(shown_host),
        "domain_length": len(shown_domain),
        "path_length": len(path),
        "query_length": len(query),
        "longest_token_length": _longest_word(shown),
        "n_dots": n_dots,
        "n_hyphens": n_hyphens,
        "n_underscores": n_underscores,
        "n_slashes": n_slashes,
        "n_question_marks": n_questions,
        "n_equals": n_equals,
        "n_ampersands": n_ampersands,
        "n_at": n_at,
        "n_percent": n_percent,
        "n_tildes": n_tildes,
        "n_digits": n_digits,
        "n_letters": n_letters,
        "n_other_special": length - n_letters - n_digits - sum(counts),
        "digit_ratio": n_digits / safe_length,
        "letter_ratio": n_letters / safe_length,
        "host_n_hyphens": shown_host.count("-"),
        "host_n_digits": sum(map(str.isdigit, shown_host)),
        "host_is_ip": int(is_ip),
        "n_subdomains": subdomain.count(".") + 1 if subdomain else 0,
        "has_punycode": int(host.startswith("xn--") or ".xn--" in host),
        "has_non_ascii": int(not canon.isascii()),
        "has_port": int(bool(parsed.port)),
        "is_hosting_platform": int(is_hosting_platform(host) and not shortener),  # a shortener has its own flag
        "has_userinfo": int(bool(parsed.userinfo)),
        "double_slash_in_path": int("//" in parsed.path),
        "http_token": int("http" in host or "http" in tail_lower),
        "brand_in_subdomain": brand_in_subdomain,
        "brand_in_domain": brand_in_domain,
        "brand_in_path": _is_impostor(_brand_hits(tail_lower) - config.ORDINARY_WORD_BRANDS, owner) if tail else 0,
        "is_shortener": int(shortener),
        "email_in_url": int("@" in extras and _EMAIL_RE.search(extras) is not None),
        "n_suspicious_words_host": words_host,
        "n_suspicious_words_path": words_path,
        "host_entropy": shannon_entropy(shown_host),
        "path_entropy": shannon_entropy(tail),
        "consonant_vowel_ratio": (len(name_letters) - vowels) / max(vowels, 1),
        "longest_digit_run": max(map(len, _DIGIT_RUN_RE.findall(shown)), default=0),
        "path_depth": sum(1 for segment in path.replace("\\", "/").split("/") if segment),
        "uppercase_ratio": sum(map(str.isupper, tail)) / max(tail_letters, 1),
        "brand_typo": brand_typo,
        **tiers,
        "sign_in_words_unvouched": 0 if vouched.tier is not None else words_host + words_path,
    }
    tld = "(ip)" if is_ip else (suffix or "(none)")
    return read, tld, values


def extract_features(text: str, popular: reputation.PopularDomains | None = None) -> dict[str, float | str]:
    """Features of one URL: ``url_norm``, ``tld`` and every numeric feature of ``FEATURE_NAMES``.

    Pure and deterministic: the same string and the same list always give the same result, nothing
    is looked up online, and no input makes it raise. ``popular`` is the list of widely used
    registered domains (``reputation.PopularDomains``); without it the popularity features stay 0.
    """
    canon, tld, values = _feature_values(text, popular)
    return {"url_norm": canon, "tld": tld, **{name: float(values[name]) for name in FEATURE_NAMES}}


def build_feature_frame(urls: Iterable[str], popular: reputation.PopularDomains | None = None) -> pd.DataFrame:
    """Feature table for many URLs: text columns ``url_norm`` and ``tld``, then the numeric features.

    This is the one function that turns URL strings into model input, for training and prediction.
    """
    norms: list[str] = []
    tlds: list[str] = []
    rows: list[list[float]] = []
    for url in urls:
        canon, tld, values = _feature_values(url, popular)
        norms.append(canon)
        tlds.append(tld)
        rows.append([values[name] for name in FEATURE_NAMES])
    matrix = np.asarray(rows, dtype=np.float32).reshape(len(rows), len(FEATURE_NAMES))
    frame = pd.DataFrame(matrix, columns=list(FEATURE_NAMES))
    frame.insert(0, "tld", tlds)
    frame.insert(0, "url_norm", norms)
    return frame
