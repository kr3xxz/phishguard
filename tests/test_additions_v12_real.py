"""The long-tail additions of v1.2 as they were built (``data/processed/train_additions_v12.csv``).

Needs the prepared data (``phishguard data``); skipped in a checkout without it. The rules themselves
are tested on invented pools in ``test_longtail.py`` and ``test_longtail_pipeline.py``; here the
real file is held against every set it must stay away from.
"""

from __future__ import annotations

import json

import pytest

from phishguard import additions, config, data, longtail
from phishguard.integrity import sha256_file

ADDITIONS_PATH = config.PROCESSED_DIR / longtail.ADDITIONS_V12_FILENAME
needs_additions = pytest.mark.skipif(not ADDITIONS_PATH.is_file(), reason="run `phishguard data` first")


@pytest.fixture(scope="module")
def added():
    return longtail.load_additions_v12()


@needs_additions
@pytest.mark.parametrize("table", ["validation", "test", "holdout", "holdout_v12"])
def test_no_addition_shares_a_registered_domain_with_an_evaluation_table(added, table):
    assert not set(added["domain"]) & set(data.load_table(table)["domain"])


@needs_additions
def test_no_addition_shares_a_registered_domain_with_a_targeted_set_or_the_challenge_set(added):
    fixtures = [*config.TARGETED_SETS.values(), *config.TARGETED_SETS_V12.values(), config.CHALLENGE_PATH]
    assert len(fixtures) == 6
    assert not set(added["domain"]) & additions._targeted_domains(fixtures)


@needs_additions
def test_every_addition_is_on_a_domain_that_earlier_training_data_does_not_hold(added):
    earlier = set(data.load_table("train")["domain"]) | set(data.load_table("train_additions")["domain"])
    assert not set(added["domain"]) & earlier


@needs_additions
def test_no_registered_domain_of_the_additions_carries_both_labels(added):
    assert int(added.groupby("domain")["label"].nunique().max()) == 1
    assert set(added["label"]) == {0, 1}


@needs_additions
def test_every_legitimate_addition_is_a_page_of_the_bundled_november_crawl(added):
    # The bundle holds index lines of HTML pages that the crawler fetched with HTTP 200 and nothing
    # else (crawlindex keeps no other line); nothing is invented and nothing was fetched here.
    from phishguard import holdout
    from phishguard.features import normalise_url

    crawled: set[str] = set()
    for name in (config.BUNDLED_RANDOM_PAGES_V12, config.BUNDLED_IDN_PAGES):
        crawled |= set(holdout.load_bundled(name)["url"].map(normalise_url))
    legitimate = added.loc[added["label"] == 0, "url"].map(normalise_url)
    assert len(legitimate) > 20_000 and legitimate.isin(crawled).all()


@needs_additions
def test_the_additions_are_what_their_report_says_and_passed_the_shortcut_check(added):
    report = json.loads((config.REPORTS_DIR / "train_additions_v12.json").read_text(encoding="utf-8"))
    assert report["sha256"] == sha256_file(ADDITIONS_PATH) and report["rows"] == len(added)
    assert added["source"].value_counts().to_dict() == report["by_source"]
    check = report["shortcut_check"]
    assert check["old_rules"]["passed"] and check["writing_tells"]["passed"] and check["bare_share"]["passed"], check
    assert check["passed"] is True
    # internationalised sites: as many legitimate as phishing URLs in the training data, additions included
    counts = report["internationalised"]
    assert counts["phishing_before"] + counts["phishing_in_the_additions"] == (
        counts["legitimate_before"] + counts["legitimate_in_the_additions"] + counts["added"]
    )
