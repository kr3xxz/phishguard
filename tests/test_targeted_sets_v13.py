"""The two targeted sets of v1.3: frozen, invented, and of the kinds the brief names."""

from __future__ import annotations

from collections import Counter

import pandas as pd
import pytest

from phishguard import config, features, hosting, idn
from phishguard.integrity import sha256_file


def _load(name: str) -> pd.DataFrame:
    return pd.read_csv(config.TARGETED_SETS_V13[name], dtype=str, keep_default_na=False, na_filter=False, encoding="utf-8")


@pytest.mark.parametrize("name", ["tenant_names", "lookalike_unlisted"])
def test_the_set_is_frozen(name):
    assert config.TARGETED_V13_SHA256.get(name), f"{name} must be frozen before any model change"
    assert sha256_file(config.TARGETED_SETS_V13[name]) == config.TARGETED_V13_SHA256[name]


@pytest.mark.parametrize("name", ["tenant_names", "lookalike_unlisted"])
def test_every_row_is_an_invented_phishing_style_address_that_can_be_analysed(name):
    rows = _load(name)
    assert list(rows.columns) == ["url", "label", "category", "note"]
    assert set(rows["label"]) == {"phishing"}
    assert rows["url"].is_unique
    assert all(features.validate_url(url).ok for url in rows["url"])
    assert all(note for note in rows["note"])


def test_the_tenant_set_has_three_kinds_of_address_on_at_least_twelve_listed_platforms():
    rows = _load("tenant_names")
    assert len(rows) >= 60
    counts = Counter(rows["category"])
    assert set(counts) == {"bare_plain", "bare_telltale", "with_page"}
    assert counts["bare_plain"] >= 20 and counts["bare_telltale"] >= 12 and counts["with_page"] >= 12
    platforms = set()
    for url, category in zip(rows["url"], rows["category"], strict=True):
        parsed = features.parse_url(url)
        platform = hosting.user_content_platform(parsed.host)
        assert platform is not None and parsed.host != platform, url  # a tenant of a platform, not the platform's own page
        platforms.add(platform)
        bare = parsed.path in ("", "/") and not parsed.query
        assert bare == (category != "with_page"), url
    assert len(platforms) >= 12


def test_a_plain_tenant_name_holds_no_sign_in_word_and_a_tell_tale_one_does():
    rows = _load("tenant_names")
    with_listed_word = 0
    for url, category in zip(rows["url"], rows["category"], strict=True):
        tenant = features.parse_url(url).host.split(".")[0]
        words = sum(1 for word in config.SUSPICIOUS_WORDS if word in tenant)
        if category == "bare_plain":
            assert words == 0 and "-" not in tenant and not any(map(str.isdigit, tenant)), url
        if category == "bare_telltale":
            assert tenant.count("-") >= 1, url  # several words, as such names are built
            with_listed_word += words >= 1
    # most tell-tale names hold a word of the project's own list; three are in German, Spanish and French
    assert with_listed_word >= 15


def test_the_look_alike_set_has_the_five_kinds_each_bare_and_with_a_sign_in_path():
    rows = _load("lookalike_unlisted")
    assert len(rows) >= 100
    counts = Counter(rows["category"])
    assert set(counts) == {"foreign_letter", "digit_swap", "letter_pair", "typo", "mixed_alphabet"}
    assert all(count >= 16 for count in counts.values())
    bare = [features.parse_url(url).path in ("", "/") for url in rows["url"]]
    assert sum(bare) == len(rows) // 2  # every look-alike host once bare and once with a path


def test_a_row_with_a_foreign_letter_mixes_alphabets_in_one_label_in_either_spelling():
    rows = _load("lookalike_unlisted")
    foreign = rows[rows["category"].isin(["foreign_letter", "mixed_alphabet"])]
    hosts = [features.parse_url(url).host for url in foreign["url"]]
    assert all(idn.host_kind(host) == "lookalike" for host in hosts)
    assert any("xn--" in host for host in hosts) and any(not host.isascii() for host in hosts)  # both spellings occur
    others = rows[~rows["category"].isin(["foreign_letter", "mixed_alphabet"])]
    assert all(features.parse_url(url).host.isascii() and "xn--" not in url for url in others["url"])


def test_no_imitated_name_of_the_look_alike_set_is_on_the_brand_list():
    rows = _load("lookalike_unlisted")
    listed = set(config.BRANDS) | set().union(*config.BRANDS.values())
    names = {note.split("'")[1] for note in rows["note"] if note.startswith("'")}
    assert len(names) >= 30
    assert not names & listed
