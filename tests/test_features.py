"""Tests for URL parsing, validation, normalisation and hand-crafted features (no network, no model)."""

from __future__ import annotations

import pytest

from phishguard import config
from phishguard.features import normalise_url, parse_url, registered_domain, validate_url

# --------------------------------------------------------------------------------------------------
# parse_url
# --------------------------------------------------------------------------------------------------

PARSE_CASES = [
    ("https://www.example.com", {"scheme": "https", "host": "www.example.com", "port": "", "path": "", "query": "", "fragment": "", "userinfo": ""}),
    ("HTTP://Example.COM:8080/Path/Page.html?x=1&y=2#frag", {"scheme": "http", "host": "example.com", "port": "8080", "path": "/Path/Page.html", "query": "x=1&y=2", "fragment": "frag"}),
    ("http://user:pw@evil.example.net/login", {"userinfo": "user:pw", "host": "evil.example.net", "path": "/login"}),
    ("http://paypal.com@198.51.100.7/a", {"userinfo": "paypal.com", "host": "198.51.100.7", "path": "/a"}),
    ("example.com/a?b", {"scheme": "", "host": "example.com", "path": "/a", "query": "b"}),
    ("example.com:8443/x", {"scheme": "", "host": "example.com", "port": "8443", "path": "/x"}),
    ("localhost:5000/x", {"scheme": "", "host": "localhost", "port": "5000", "path": "/x"}),
    ("foo:bar@example.com/x", {"scheme": "", "userinfo": "foo:bar", "host": "example.com", "path": "/x"}),
    ("http://[2001:db8::1]:8080/x", {"host": "2001:db8::1", "port": "8080", "path": "/x"}),
    ("https://example.com?x=1", {"host": "example.com", "path": "", "query": "x=1"}),
    ("https://example.com#top", {"host": "example.com", "path": "", "fragment": "top"}),
    ("https://example.com/a#b?c", {"path": "/a", "query": "", "fragment": "b?c"}),
    ("https://example.com./", {"host": "example.com", "path": "/"}),
    ("http:\\\\example.com\\a\\b", {"scheme": "http", "host": "example.com", "path": "\\a\\b"}),
    ("http:///example.com/a", {"scheme": "http", "host": "example.com", "path": "/a"}),
    ("http://%65xample.com/", {"host": "example.com"}),
    ("javascript:alert(1)", {"scheme": "javascript", "host": ""}),
    ("data:text/html,<h1>x</h1>", {"scheme": "data", "host": ""}),
    ("mailto:someone@example.com", {"scheme": "mailto", "host": ""}),
    ("ftp://files.example.com/a.zip", {"scheme": "ftp", "host": "files.example.com", "path": "/a.zip"}),
]


@pytest.mark.parametrize(("url", "expected"), PARSE_CASES, ids=[c[0][:40] for c in PARSE_CASES])
def test_parse_url_splits_the_parts(url, expected):
    parsed = parse_url(url)
    for field, value in expected.items():
        assert getattr(parsed, field) == value, f"{field} of {url!r}"


# --------------------------------------------------------------------------------------------------
# registered_domain
# --------------------------------------------------------------------------------------------------

DOMAIN_CASES = [
    ("https://a.b.example.co.uk/x", "example.co.uk"),
    ("https://www.example.com", "example.com"),
    ("http://EXAMPLE.com/abc", "example.com"),
    ("https://paypal.com.secure-login.xyz/", "secure-login.xyz"),
    ("http://192.168.0.1/login", "192.168.0.1"),
    ("http://[2001:db8::1]/", "2001:db8::1"),
    ("https://foo.github.io/x", "github.io"),
    ("http://localhost:8000", "localhost"),
    ("sub.example.org/path", "example.org"),
]


@pytest.mark.parametrize(("url", "expected"), DOMAIN_CASES)
def test_registered_domain(url, expected):
    assert registered_domain(url) == expected


# --------------------------------------------------------------------------------------------------
# normalise_url (the shortcut-removing canonical form used for training and prediction alike)
# --------------------------------------------------------------------------------------------------

NORMALISE_CASES = [
    ("https://www.example.com", "example.com"),
    ("http://example.com/", "example.com"),
    ("HTTPS://WWW.Example.COM/Path?Q=1#Frag", "example.com/Path?Q=1"),  # the fragment is dropped
    ("https://example.com/#top", "example.com"),
    ("https://example.com/a#b?c", "example.com/a"),
    ("example.com", "example.com"),
    ("www.example.com/a", "example.com/a"),
    ("http://www.example.com:8080/", "example.com:8080"),
    ("https://www.co.uk/x", "www.co.uk/x"),  # here "www" is the registered name, not a prefix
    ("https://www.www.example.com", "example.com"),  # repeated prefixes all go, so the form is stable
    ("https://www.www.co.uk", "www.co.uk"),
    ("https://www2.example.com", "www2.example.com"),
    ("http://user@www.example.com/", "user@example.com"),
    ("https://example.com/?a=1", "example.com/?a=1"),
    ("https://example.com?a=1", "example.com?a=1"),
    ("https://www.example.com/a/b/", "example.com/a/b/"),
    ("http://192.168.0.1/", "192.168.0.1"),
    ("http://[2001:db8::1]:8080/x", "[2001:db8::1]:8080/x"),
    ("https://shop.www.example.com/", "shop.www.example.com"),
]


@pytest.mark.parametrize(("url", "expected"), NORMALISE_CASES)
def test_normalise_url(url, expected):
    assert normalise_url(url) == expected


def test_normalise_url_makes_scheme_www_and_root_slash_variants_identical():
    variants = ["https://www.example.org", "http://www.example.org", "http://example.org/", "https://example.org", "example.org", "WWW.EXAMPLE.ORG/"]
    assert {normalise_url(variant) for variant in variants} == {"example.org"}


@pytest.mark.parametrize("url", [case[0] for case in NORMALISE_CASES])
def test_normalise_url_is_idempotent(url):
    once = normalise_url(url)
    assert normalise_url(once) == once


# --------------------------------------------------------------------------------------------------
# validate_url
# --------------------------------------------------------------------------------------------------

VALID_INPUTS = [
    ("https://www.example.com", "https://www.example.com"),
    ("example.com/path", "example.com/path"),
    ("  https://example.com \n", "https://example.com"),
    ("hxxp://example[.]com/x", "http://example.com/x"),
    ("hxxps[://]login.example[dot]com", "https://login.example.com"),
    ("HTTP://EXAMPLE.COM", "HTTP://EXAMPLE.COM"),
    ("http://localhost:5000/", "http://localhost:5000/"),
    ("http://192.168.0.1/login", "http://192.168.0.1/login"),
    ("http://[2001:db8::1]/", "http://[2001:db8::1]/"),
    ("https://example.com/\U0001F642?q=café", "https://example.com/\U0001F642?q=café"),
    ("https://pаypal.com/", "https://pаypal.com/"),
]


@pytest.mark.parametrize(("raw", "cleaned"), VALID_INPUTS)
def test_validate_url_accepts_and_cleans(raw, cleaned):
    result = validate_url(raw)
    assert result.ok, result.message
    assert result.url == cleaned
    assert result.code == "" and result.message == ""


INVALID_INPUTS = [
    (None, "not_a_string"),
    (123, "not_a_string"),
    (b"http://example.com", "not_a_string"),
    ("", "empty"),
    ("   \t\n", "empty"),
    ("a" * (config.MAX_URL_LENGTH + 1), "too_long"),
    ("http://example.com/" + "a" * 100_000, "too_long"),
    ("http://exa mple.com", "whitespace"),
    ("http://example.com/a b", "whitespace"),
    ("http://example.com/\x00", "control_characters"),
    ("http://example.com/a\x07b", "control_characters"),
    ("http://example.com/‮gpj.exe", "invisible_characters"),
    ("http://exam​ple.com/", "invisible_characters"),
    ("javascript:alert(1)", "unsupported_scheme"),
    ("data:text/html,<script>alert(1)</script>", "unsupported_scheme"),
    ("ftp://example.com/file", "unsupported_scheme"),
    ("mailto:someone@example.com", "unsupported_scheme"),
    ("http://", "no_host"),
    ("https:///", "no_host"),
    ("hello", "not_a_url"),
    ("\U0001F600", "not_a_url"),
    ("http://exa<mple.com/", "invalid_host"),
    ("<script>alert(1)</script>", "invalid_host"),
]


@pytest.mark.parametrize(("raw", "code"), INVALID_INPUTS, ids=[c[1] + str(i) for i, c in enumerate(INVALID_INPUTS)])
def test_validate_url_rejects_with_a_reason(raw, code):
    result = validate_url(raw)
    assert not result.ok
    assert result.code == code
    assert result.url == ""
    assert result.message  # a plain-English explanation is always given


# --------------------------------------------------------------------------------------------------
# Hand-crafted features: expected values worked out by hand
# --------------------------------------------------------------------------------------------------
from phishguard.features import (  # noqa: E402
    FEATURE_NAMES,
    FEATURE_SPECS,
    build_feature_frame,
    extract_features,
    shannon_entropy,
)

PUNYCODE_PAYPAL = "xn--" + "pаypal".encode("punycode").decode("ascii")  # Cyrillic "a" inside
LONG_TOKEN = "averyveryverylongtokenhere"

FEATURE_CASES = [
    # the two examples named in the build prompt
    (
        "http://192.168.0.1/login",
        {
            "url_norm": "192.168.0.1/login", "tld": "(ip)", "host_is_ip": 1, "url_length": 17, "host_length": 11,
            "domain_length": 11, "path_length": 6, "query_length": 0, "longest_token_length": 5, "n_dots": 3,
            "n_slashes": 1, "n_digits": 8, "n_letters": 5, "n_other_special": 0, "digit_ratio": 8 / 17,
            "letter_ratio": 5 / 17, "host_n_digits": 8, "n_subdomains": 0, "n_suspicious_words_path": 1,
            "n_suspicious_words_host": 0, "longest_digit_run": 3, "path_depth": 1, "brand_in_path": 0, "has_port": 0,
        },
    ),
    (
        "https://paypal.com.secure-login.xyz/",
        {
            "url_norm": "paypal.com.secure-login.xyz", "tld": "xyz", "url_length": 27, "host_length": 27,
            "domain_length": 12, "n_subdomains": 2, "n_dots": 3, "n_hyphens": 1, "host_n_hyphens": 1,
            "brand_in_subdomain": 1, "brand_in_domain": 0, "brand_in_path": 0, "n_suspicious_words_host": 2,
            "path_length": 0, "n_slashes": 0, "host_is_ip": 0, "longest_token_length": 6, "path_entropy": 0.0,
        },
    ),
    # a plain legitimate home page
    (
        "https://www.wikipedia.org/",
        {
            "url_norm": "wikipedia.org", "tld": "org", "url_length": 13, "host_length": 13, "domain_length": 9,
            "n_dots": 1, "n_subdomains": 0, "n_digits": 0, "n_letters": 12, "letter_ratio": 12 / 13, "host_is_ip": 0,
            "has_userinfo": 0, "double_slash_in_path": 0, "http_token": 0, "brand_in_subdomain": 0,
            "brand_in_domain": 0, "brand_in_path": 0, "is_shortener": 0, "is_hosting_platform": 0,
            "n_suspicious_words_host": 0, "n_suspicious_words_path": 0, "has_punycode": 0, "has_non_ascii": 0,
            "email_in_url": 0, "path_depth": 0,
        },
    ),
    # tricks
    ("http://user@evil.example.net/a", {"has_userinfo": 1, "n_at": 1, "n_subdomains": 1, "domain_length": 7}),
    ("https://example.com//double//slash", {"double_slash_in_path": 1, "n_slashes": 4, "path_depth": 2}),
    (
        "https://example.com/redirect?url=http://other.example.org/",
        {"http_token": 1, "n_question_marks": 1, "n_equals": 1, "query_length": 29, "path_length": 9, "n_slashes": 4, "double_slash_in_path": 0},
    ),
    ("http://http-example.com/", {"http_token": 1}),
    ("https://example.com/", {"http_token": 0}),
    ("https://example.com:8443/", {"url_norm": "example.com:8443", "has_port": 1, "url_length": 16, "n_other_special": 1, "n_digits": 4}),
    ("https://bit.ly/3xYzAbC", {"is_shortener": 1, "path_length": 8, "uppercase_ratio": 0.5, "longest_digit_run": 1}),
    ("https://foo.web.app/", {"is_hosting_platform": 1, "n_subdomains": 1, "tld": "app"}),
    # look-alikes
    (f"https://{PUNYCODE_PAYPAL}.com/", {"has_punycode": 1, "brand_in_domain": 1, "has_non_ascii": 0}),
    # the same host typed in its own letters: read in its wire spelling since v1.2, so both spellings
    # are one address (until v1.1 this one had has_non_ascii 1 and has_punycode 0)
    ("https://pаypal.com/", {"has_non_ascii": 0, "brand_in_domain": 1, "has_punycode": 1, "tld": "com"}),
    ("https://paypa1-login.com/", {"brand_in_domain": 1, "n_suspicious_words_host": 1}),
    ("https://g00gle.example.net/", {"brand_in_subdomain": 1, "brand_in_domain": 0}),
    # brands: official domains are not flagged, impostors are
    (
        "https://login.microsoftonline.com/common/oauth2/authorize?client_id=abc",
        {"brand_in_subdomain": 0, "brand_in_domain": 0, "brand_in_path": 0, "n_suspicious_words_host": 1, "n_subdomains": 1, "n_underscores": 1},
    ),
    ("https://paypal.com/signin", {"brand_in_domain": 0, "brand_in_path": 0, "n_suspicious_words_path": 1}),
    ("https://www.paypal.com/paypal/help", {"brand_in_path": 0}),
    ("https://www.amazon.co.uk/dp/B000", {"brand_in_domain": 0, "brand_in_path": 0}),
    ("https://amazon.account-check.com/", {"brand_in_subdomain": 1, "n_suspicious_words_host": 1}),
    ("http://secure-paypal-login.example.com/", {"brand_in_subdomain": 1, "n_suspicious_words_host": 2, "host_n_hyphens": 2}),
    ("https://paypal-secure.com/", {"brand_in_domain": 1}),
    ("https://apple-id-verify.com/", {"brand_in_domain": 1}),
    ("https://pineapple-farm.com/", {"brand_in_domain": 0}),  # "apple" must be a whole token
    ("https://purchase-history.example.com/", {"brand_in_subdomain": 0}),  # "chase" inside "purchase"
    (
        "http://example.com/paypal/verify.php?email=user@example.org",
        {"brand_in_path": 1, "email_in_url": 1, "n_suspicious_words_path": 1, "n_at": 1, "has_userinfo": 0},
    ),
    # e-mail addresses, including the dropped fragment and percent-encoding
    ("https://example.com/login#victim@example.org", {"url_norm": "example.com/login", "email_in_url": 1, "n_at": 0}),
    ("https://example.com/a?e=user%40example.org", {"email_in_url": 1}),
    # suspicious words are counted once each
    ("http://login-login.example.com/login/update", {"n_suspicious_words_host": 1, "n_suspicious_words_path": 2}),
    # counts and ratios
    ("http://1234.com", {"url_norm": "1234.com", "digit_ratio": 0.5, "letter_ratio": 0.375, "host_n_digits": 4, "longest_digit_run": 4}),
    ("https://example.com/id/12345/x9", {"longest_digit_run": 5, "path_depth": 3}),
    ("https://example.com/a%20b%2Fc", {"n_percent": 2}),
    ("https://example.edu/~user/", {"n_tildes": 1, "path_depth": 1, "tld": "edu"}),
    (
        "https://example.com/a_b?x=1&y=2&z=3",
        {"n_underscores": 1, "n_ampersands": 2, "n_equals": 3, "n_question_marks": 1, "query_length": 11},
    ),
    (f"https://example.com/{LONG_TOKEN}/x", {"longest_token_length": len(LONG_TOKEN)}),
    ("https://example.com/AbCd", {"uppercase_ratio": 0.5}),
    # hosts
    ("https://a.b.c.example.co.uk/x", {"n_subdomains": 3, "tld": "co.uk", "domain_length": 7}),
    ("https://www.sub.example.com", {"host_length": 15, "n_subdomains": 1}),
    ("http://0xC0A80001/", {"host_is_ip": 1}),
    ("http://3232235521/", {"host_is_ip": 1}),
    ("http://[2001:db8::1]/", {"host_is_ip": 1, "tld": "(ip)"}),
    # randomness
    ("https://strength.com", {"consonant_vowel_ratio": 7.0}),
    ("https://aeiou.com", {"consonant_vowel_ratio": 0.0}),
    ("https://www.rhythm.org", {"consonant_vowel_ratio": 6.0}),
]


@pytest.mark.parametrize(("url", "expected"), FEATURE_CASES, ids=[case[0][:45] for case in FEATURE_CASES])
def test_extract_features_known_values(url, expected):
    features = extract_features(url)
    for name, value in expected.items():
        if isinstance(value, str):
            assert features[name] == value, name
        else:
            assert features[name] == pytest.approx(value), name


@pytest.mark.parametrize(
    ("text", "bits"), [("", 0.0), ("aaaa", 0.0), ("aabb", 1.0), ("abcd", 2.0), ("abcdefgh", 3.0)]
)
def test_shannon_entropy(text, bits):
    assert shannon_entropy(text) == pytest.approx(bits)


def test_host_entropy_is_the_entropy_of_the_host_text():
    assert extract_features("https://abab.com")["host_entropy"] == pytest.approx(shannon_entropy("abab.com"))


def test_features_ignore_scheme_www_root_slash_and_fragment():
    variants = ["https://www.example.org/x", "http://example.org/x", "example.org/x", "HTTP://WWW.EXAMPLE.ORG/x#part"]
    results = [extract_features(variant) for variant in variants]
    assert all(result == results[0] for result in results)
    assert extract_features("https://example.org/") == extract_features("example.org")


def test_features_are_deterministic():
    url = "http://secure-paypal-login.example.com/verify.php?id=123&e=user@example.org"
    assert extract_features(url) == extract_features(url)


JUNK_INPUTS = [
    "",
    "   ",
    "javascript:alert(1)",
    "data:text/html,<h1>x</h1>",
    "http://" + "a" * 10_000 + ".com/" + "b" * 10_000,
    "https://example.com/" + "\U0001F600" * 50,
    "http://exa\x00mple.com/\x07",
    "‮http://example.com",
    "%%%%",
    "http://[::1",
    "://",
    "@@@",
    "http://xn--/",
    "http://xn--zzzzzzzzzzzz.com/",
    "http://éèê.example.com/café",
    "a" * 100_000,
]


@pytest.mark.parametrize("text", JUNK_INPUTS, ids=[f"junk{i}" for i in range(len(JUNK_INPUTS))])
def test_extract_features_never_raises_and_returns_finite_numbers(text):
    import math

    features = extract_features(text)
    assert set(FEATURE_NAMES) <= set(features)
    for name in FEATURE_NAMES:
        assert math.isfinite(features[name]), name
        assert features[name] >= 0, name


def test_feature_specs_describe_every_feature():
    names = [spec.name for spec in FEATURE_SPECS]
    assert names == list(FEATURE_NAMES)
    assert len(names) == len(set(names)) and len(names) >= 40
    for spec in FEATURE_SPECS:
        assert spec.description and spec.high and spec.low and spec.group


def test_build_feature_frame_has_text_columns_then_numeric_features():
    import numpy as np

    frame = build_feature_frame(["https://www.wikipedia.org/", "http://192.168.0.1/login"])
    assert list(frame.columns) == ["url_norm", "tld", *FEATURE_NAMES]
    assert frame["url_norm"].tolist() == ["wikipedia.org", "192.168.0.1/login"]
    assert frame["tld"].tolist() == ["org", "(ip)"]
    numeric = frame[list(FEATURE_NAMES)].to_numpy()
    assert numeric.dtype == np.float32
    assert np.isfinite(numeric).all()
    assert frame.loc[1, "host_is_ip"] == 1.0
