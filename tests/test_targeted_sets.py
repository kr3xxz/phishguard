"""The hand-made targeted sets of v1.1 are evaluation data: well-formed, varied and frozen."""

from __future__ import annotations

import pandas as pd
import pytest

from phishguard import config
from phishguard.features import is_ip_host, normalise_url, parse_url, validate_url
from phishguard.integrity import sha256_file

MINIMUM_ROWS = {"legit_signin": 150, "lookalike_tricks": 100, "hosted_phishing": 60}
EXPECTED_LABEL = {"legit_signin": "legitimate", "lookalike_tricks": "phishing", "hosted_phishing": "phishing"}


def _load(name: str) -> pd.DataFrame:
    return pd.read_csv(config.TARGETED_SETS[name], dtype=str, keep_default_na=False, na_filter=False, encoding="utf-8")


@pytest.mark.parametrize("name", sorted(MINIMUM_ROWS))
def test_set_has_enough_rows_one_label_and_a_note_per_row(name):
    frame = _load(name)
    assert list(frame.columns[:4]) == ["url", "label", "category", "note"]
    assert len(frame) >= MINIMUM_ROWS[name]
    assert set(frame["label"]) == {EXPECTED_LABEL[name]}
    assert (frame["category"].str.len() > 0).all() and (frame["note"].str.len() > 0).all()


@pytest.mark.parametrize("name", sorted(MINIMUM_ROWS))
def test_every_url_can_be_analysed_and_none_is_repeated(name):
    frame = _load(name)
    checks = [validate_url(url) for url in frame["url"]]
    assert [frame["url"][i] for i, check in enumerate(checks) if not check.ok] == []
    keys = pd.Series([normalise_url(check.url) for check in checks])
    assert keys[keys.duplicated()].tolist() == []


@pytest.mark.parametrize("name", sorted(MINIMUM_ROWS))
def test_set_is_frozen(name):
    assert sha256_file(config.TARGETED_SETS[name]) == config.TARGETED_SHA256[name]


def test_lookalike_set_covers_every_trick_named_in_the_brief():
    frame = _load("lookalike_tricks")
    counts = frame["category"].value_counts().to_dict()
    for category in ("brand_in_subdomain", "typosquat", "homograph", "punycode", "at_trick", "ip_host",
                     "random_subdomain", "brand_words"):
        assert counts.get(category, 0) >= 7, category


def test_lookalike_rows_really_use_the_trick_of_their_category():
    frame = _load("lookalike_tricks")
    hosts = {url: parse_url(validate_url(url).url) for url in frame["url"]}
    for row in frame.itertuples():
        parsed = hosts[row.url]
        if row.category == "homograph":
            assert not parsed.host.isascii(), row.url
        if row.category == "punycode":
            assert "xn--" in parsed.host, row.url
        if row.category == "ip_host":
            assert is_ip_host(parsed.host), row.url
        if row.category == "at_trick":
            assert parsed.userinfo, row.url
        if row.category == "random_subdomain":
            labels = parsed.host.split(".")[:-2]
            assert len(labels) >= 3 or max(len(label) for label in labels) >= 10, row.url


def test_hosted_set_covers_many_platforms():
    frame = _load("hosted_phishing")
    assert frame["category"].nunique() >= 20
    for platform in ("github.io", "sites.google.com", "web.app", "netlify.app", "blogspot.com", "weebly.com",
                     "google_forms", "google_drive"):
        assert platform in set(frame["category"]), platform


def test_legitimate_sign_in_set_is_varied_and_every_row_has_a_provenance():
    frame = _load("legit_signin")
    assert {"style", "provenance", "evidence"} <= set(frame.columns)
    assert set(frame["provenance"]) <= {"commoncrawl", "apple", "brief"}
    assert (frame["evidence"].str.len() > 0).all()
    for category in ("bank", "email", "cloud", "social", "shop", "government", "university"):
        assert (frame["category"] == category).sum() >= 5, category
    assert set(frame["style"]) >= {"signin", "account", "password", "verify"}
    hosts = [parse_url(validate_url(url).url) for url in frame["url"]]
    assert sum(1 for parsed in hosts if parsed.query) >= 10  # query strings
    assert sum(1 for parsed in hosts if parsed.host.split(".")[0] in {"login", "accounts", "account", "signin", "auth", "id", "sso"}) >= 10
    for url in ("https://github.com/login", "https://accounts.google.com/signin", "https://www.paypal.com/signin"):
        assert url in set(frame["url"]), url
