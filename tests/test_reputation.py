"""Domain reputation: a ranked list of widely used registered domains, and who may benefit from it.

The list never makes a URL safe on its own. These tests pin the rule that decides whether the
popularity of a registered domain may be counted for a URL at all ("vouching"), with the look-alike
cases named in the v1.1 brief.
"""

from __future__ import annotations

import zipfile

import pytest

from phishguard import data, reputation
from phishguard.features import parse_url, validate_url

POPULAR = reputation.PopularDomains(
    ["google.com", "paypal.com", "github.com", "microsoft.com", "apple.com", "live.com", "weebly.com", "github.io",
     "wikipedia.org", "bbc.co.uk", "office.com", "bit.ly"]
    + [f"filler{n}.com" for n in range(988)]  # ranks 13 to 1,000
    + ["midsize.com"]  # rank 1,001
    + [f"more{n}.org" for n in range(8_999)]  # up to rank 10,000
    + ["smallbank.com"]  # rank 10,001
)


def vouch(url: str):
    return reputation.vouch(parse_url(validate_url(url).url), POPULAR)


# --------------------------------------------------------------------------------------------------
# the list
# --------------------------------------------------------------------------------------------------


def test_rank_is_the_position_in_the_list_and_none_for_everything_else():
    assert POPULAR.rank("google.com") == 1 and POPULAR.rank("paypal.com") == 2
    assert POPULAR.rank("smallbank.com") == 10_001
    assert POPULAR.rank("paypa1.com") is None and POPULAR.rank("") is None
    assert len(POPULAR) == 10_001


def test_tiers_are_top_thousand_ten_thousand_and_hundred_thousand():
    assert [reputation.tier_of(rank) for rank in (1, 1_000, 1_001, 10_000, 10_001, 100_000, 100_001, None)] == [
        "1k", "1k", "10k", "10k", "100k", "100k", None, None,
    ]


def test_reference_file_is_built_from_the_tranco_archive_and_round_trips(tmp_path):
    archive = tmp_path / "tranco.zip"
    with zipfile.ZipFile(archive, "w") as handle:
        handle.writestr("top-1m.csv", "1,google.com\n2,paypal.com\n3,github.com\n4,example.org\n")
    path = tmp_path / "reference" / "popular.txt"
    digest = reputation.build_reference(archive, path, top=3)
    assert path.read_text(encoding="utf-8") == "google.com\npaypal.com\ngithub.com\n"
    assert digest == data.sha256_file(path)
    loaded = reputation.PopularDomains.from_file(path, digest)
    assert loaded.rank("github.com") == 3 and loaded.rank("example.org") is None and loaded.sha256 == digest


def test_a_changed_reference_file_is_refused(tmp_path):
    path = tmp_path / "popular.txt"
    path.write_text("google.com\nevil.example\n", encoding="utf-8", newline="\n")
    with pytest.raises(reputation.ReputationIntegrityError):
        reputation.PopularDomains.from_file(path, "0" * 64)
    with pytest.raises(FileNotFoundError):
        reputation.PopularDomains.from_file(tmp_path / "missing.txt", "0" * 64)


# --------------------------------------------------------------------------------------------------
# who is vouched for
# --------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "url, expected",
    [
        ("https://github.com/login", ("github.com", 3, "1k", "main")),
        ("https://www.paypal.com/signin", ("paypal.com", 2, "1k", "main")),
        ("https://accounts.google.com/signin", ("google.com", 1, "1k", "main")),  # sign-in host counts as main
        ("https://login.live.com/", ("live.com", 6, "1k", "main")),
        ("https://dashboard.midsize.com/login", ("midsize.com", 1_001, "10k", "sub")),
        ("https://www.smallbank.com/online/login", ("smallbank.com", 10_001, "100k", "main")),
        ("https://www.wikipedia.org/", ("wikipedia.org", 9, "1k", "main")),
        ("https://www.bbc.co.uk/news", ("bbc.co.uk", 10, "1k", "main")),
    ],
)
def test_popular_registered_domains_are_vouched_for(url, expected):
    result = vouch(url)
    assert (result.domain, result.rank, result.tier, result.kind) == expected and result.reason is None


LOOKALIKES = [
    # the registered domain decides, not what stands in front of it
    ("http://paypal.com.secure-login.xyz/signin", "not popular"),
    ("https://www.paypal.com.evil.xyz/", "not popular"),
    ("https://accounts.google.com.signin-check.site/ServiceLogin", "not popular"),
    # typosquats are simply not on the list
    ("https://paypa1.com/login", "not popular"),
    ("http://rnicrosoft.com/account/signin", "not popular"),
    ("https://gooogle.com/accounts/signin", "not popular"),
    # homographs are registered domains of their own, and those are not on the list. (v1.1 gave the
    # reason "look-alike characters" for every host with punycode or non-ASCII letters; since v1.2
    # such a host is looked up like any other: tests/test_reputation_v12.py.)
    ("https://xn--pypal-4ve.com/signin", "not popular"),
    ("https://pаypal.com/signin", "not popular"),
    ("https://gооgle.com/accounts/signin", "not popular"),
    # what precedes an @ is not the host
    ("https://www.paypal.com@198.51.100.23/signin", "IP address"),
    ("http://github.com@repo-access.work/login", "user part before @"),
    ("https://user@github.com/login", "user part before @"),
    # an IP address has no reputation
    ("http://192.168.1.10/paypal/login.php", "IP address"),
    # user content and shorteners: popularity of the platform is not counted
    ("https://random-verify-acc.github.io/paypal/login", "user content"),
    ("https://secure-mail-update.weebly.com/", "user content"),
    ("https://sites.google.com/view/account-verify-88231/home", "user content"),
    ("https://docs.google.com/forms/d/e/1FAIpQLSdX9k2m/viewform", "user content"),
    ("https://bit.ly/3xVerifyAcct", "user content"),
    # redirectors: the address carried along must itself be vouched for
    ("https://www.google.com/url?q=https://evil-site.xyz/login", "leads to another site"),
    ("https://github.com/login?return_to=https%3A%2F%2Fpaypa1.com%2F", "leads to another site"),
]


@pytest.mark.parametrize("url, reason", LOOKALIKES)
def test_lookalikes_and_user_content_are_never_vouched_for(url, reason):
    result = vouch(url)
    assert result.tier is None and result.kind is None
    assert result.reason == reason


def test_a_return_address_on_a_vouched_site_keeps_the_credit():
    assert vouch("https://accounts.google.com/signin?continue=https%3A%2F%2Fmail.google.com%2F").tier == "1k"
    assert vouch("https://login.live.com/?wreply=https://www.office.com/landing").tier == "1k"
    assert vouch("https://github.com/login?return_to=%2Fsettings").tier == "1k"


def test_only_a_main_or_sign_in_host_earns_the_popularity_credit():
    # Any other subdomain may belong to a tenant of a platform that nobody has listed: its tier is
    # known and its sign-in words are not held against it, but the popularity is not counted.
    assert vouch("https://github.com/login").credit == "1k"
    assert vouch("https://www.paypal.com/signin").credit == "1k"
    assert vouch("https://accounts.google.com/signin").credit == "1k"
    assert vouch("https://www.smallbank.com/online/login").credit == "100k"
    for url in ("https://dashboard.midsize.com/login", "https://victim-update.midsize.com/", "https://en.wikipedia.org/wiki/Phishing"):
        ordinary = vouch(url)
        assert ordinary.kind == "sub" and ordinary.tier is not None and ordinary.credit is None
    assert vouch("https://paypa1.com/login").credit is None
    assert vouch("https://random-verify-acc.github.io/paypal/login").credit is None


def test_a_brand_impostor_in_the_host_cancels_the_credit():
    # the caller passes what the brand features found
    parsed = parse_url("https://paypal.midsize.com/login")
    assert reputation.vouch(parsed, POPULAR, brand_mismatch=True).reason == "brand name on a foreign domain"
    assert reputation.vouch(parsed, POPULAR, brand_mismatch=False).tier == "10k"


def test_the_platform_is_reported_for_user_content_on_a_popular_domain():
    result = vouch("https://random-verify-acc.github.io/paypal/login")
    assert result.platform == "github.io" and result.rank == 8  # ranked, and still not counted
    assert vouch("https://unknown-site.example/login").platform is None


def test_without_a_list_nothing_is_vouched_for():
    parsed = parse_url("https://github.com/login")
    result = reputation.vouch(parsed, None)
    assert result.tier is None and result.reason == "not popular"
