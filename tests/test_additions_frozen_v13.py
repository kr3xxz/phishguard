"""The training additions of v1.1 and v1.2 are frozen: every later build has to give the same rows.

Found by the fresh-copy check of v1.3. The top-up of legitimate home pages with internationalised
names (release 1.2, 125 rows) leaves out names that are look-alikes, and it asked the live feature
code which names those are. v1.3 changed what the feature ``brand_typo`` means, one of 2,478
candidates (a Cyrillic name made of letters that are twins of Latin ones) dropped out of the pool,
the seeded shuffle moved, and a fresh copy chose 70 other pages of the 125, trained another model
and failed its regression tests. The model that was released and scored had been trained on the
rows of release 1.2, which were still on disk.

Since then the top-up asks what release 1.2 called a look-alike, and both sets of additions are
pinned by SHA-256 and checked when they are built, like the hold-outs.
"""

from __future__ import annotations

import json

import pandas as pd
import pytest

from phishguard import additions, config, data, longtail
from phishguard.features import extract_features
from phishguard.integrity import sha256_file

LATIN_TWINS = "https://xn--e1ash.cc/"  # сео.cc: three Cyrillic letters, each the twin of a Latin one


def test_the_top_up_asks_what_release_12_called_a_look_alike_and_not_the_live_features():
    # the live code of v1.3 calls a label of Latin twins under a Latin ending a look-alike spelling
    live = extract_features(LATIN_TWINS)
    assert (live["brand_in_domain"], live["brand_typo"]) == (1.0, 1.0)
    # release 1.2 did not, and such a name was a candidate for its top-up
    assert longtail.look_alike_for_release_12(LATIN_TWINS) is False
    pages = pd.DataFrame({"url": [LATIN_TWINS, "https://xn--80ak6aa92e.com/", "https://xn--80aswg.xn--p1ai/"], "kind": "root", "domain_pages": 9})
    kept = set(longtail._idn_candidates(pages, set(), 5)["url"])
    assert LATIN_TWINS in kept and "https://xn--80aswg.xn--p1ai/" in kept
    assert "https://xn--80ak6aa92e.com/" not in kept  # reads as "apple": left out then and now


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("https://xn--80ak6aa92e.com/", True),  # Cyrillic twins that read as a brand
        ("https://paypa1.example.org/", True),  # a brand through a digit, in front of another domain
        ("https://gooogle.example.org/", True),  # one typing error away, in the subdomain
        ("https://paypall.com/", True),  # and in the domain (no list of widely used domains is asked)
        ("https://xn--mller-kva.de/", False),
        ("https://www.example.org/", False),
        ("http://198.51.100.7/", False),
    ],
)
def test_the_reading_of_release_12_is_its_three_brand_features_without_a_reference_list(url, expected):
    assert longtail.look_alike_for_release_12(url) is expected


def test_both_sets_of_additions_are_pinned():
    assert config.ADDITIONS_SHA256 == "4a23d10aa15640da0f0233d4d36de55a9c891cdfc6444b7c331839a9abcc3965"
    assert config.ADDITIONS_V12_SHA256 == "73d04cbcc7a76e80a59b9a7f3308e9f749d54fa17fde3aaf888f4824033627b3"


@pytest.mark.skipif(not (config.PROCESSED_DIR / longtail.ADDITIONS_V12_FILENAME).is_file(), reason="run `phishguard data` first")
def test_the_additions_on_disk_are_the_frozen_ones_and_those_that_release_12_was_trained_on():
    assert sha256_file(config.PROCESSED_DIR / additions.ADDITIONS_FILENAME) == config.ADDITIONS_SHA256
    assert sha256_file(config.PROCESSED_DIR / longtail.ADDITIONS_V12_FILENAME) == config.ADDITIONS_V12_SHA256
    archived = config.MODELS_DIR / "archive" / "metadata_1.2.json"
    if archived.is_file():  # a rebuilt copy has no archive
        datasets = json.loads(archived.read_text(encoding="utf-8"))["datasets"]
        assert datasets["additions"]["sha256"] == config.ADDITIONS_SHA256
        assert datasets["additions_v12"]["sha256"] == config.ADDITIONS_V12_SHA256
    saved = config.MODELS_DIR / config.METADATA_FILENAME
    if saved.is_file():
        datasets = json.loads(saved.read_text(encoding="utf-8"))["datasets"]
        assert datasets["additions_v12"]["sha256"] == config.ADDITIONS_V12_SHA256  # v1.3 added no training row (D-085)


def test_the_frozen_hash_applies_to_the_project_data_only(tmp_path):
    # a test builds tiny tables in a folder of its own: the hash of the project's table says nothing about those
    assert data.frozen_sha256(config.PROCESSED_DIR, None, config.ADDITIONS_V12_SHA256) == config.ADDITIONS_V12_SHA256
    assert data.frozen_sha256(tmp_path, None, config.ADDITIONS_V12_SHA256) == ""
    assert data.frozen_sha256(config.PROCESSED_DIR, "", config.ADDITIONS_V12_SHA256) == ""  # switched off by the caller
    assert data.frozen_sha256(tmp_path, "ab" * 32, config.ADDITIONS_V12_SHA256) == "ab" * 32  # asked for by the caller


def test_a_table_that_is_not_the_frozen_one_is_refused_with_the_reason(tmp_path):
    table = tmp_path / "train_additions_v12.csv"
    table.write_text("url,label\n", encoding="utf-8")
    assert data.check_frozen(table, sha256_file(table), "the long-tail training additions of v1.2") == sha256_file(table)
    assert data.check_frozen(table, "", "anything") == sha256_file(table)  # nothing pinned: nothing to check
    with pytest.raises(data.HashMismatchError, match="frozen") as error:
        data.check_frozen(table, "0" * 64, "the long-tail training additions of v1.2")
    assert "the long-tail training additions of v1.2" in str(error.value) and "training data" in str(error.value)
