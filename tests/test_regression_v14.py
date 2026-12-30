"""The scorecard of release 1.4 as a record.

Until v1.5 this file held the limits that the saved model had to keep; they moved to
``test_regression_v15.py`` when model 1.5 became the saved model. What stays here is what belongs to
release 1.4 alone: its scorecard with the verdict of every target, as it was archived
(``reports/archive/v1.4/``). Model 1.4 itself can still be run from the archive (``scripts/rollback_check.py``).
"""

from __future__ import annotations

import json

import pytest

from phishguard import config, scorecard_v14

ARCHIVE = config.REPORTS_DIR / "archive" / "v1.4"

needs_archive = pytest.mark.skipif(not (ARCHIVE / f"{scorecard_v14.SCORECARD_STEM}.json").is_file() or not (config.MODELS_DIR / "archive" / "metadata_1.4.json").is_file(),
                                   reason="this copy has no archive of release 1.4")


def _card() -> dict:
    return json.loads((ARCHIVE / f"{scorecard_v14.SCORECARD_STEM}.json").read_text(encoding="utf-8"))


@needs_archive
def test_the_archived_scorecard_is_that_of_model_14_and_keeps_every_verdict():
    card, metadata = _card(), json.loads((config.MODELS_DIR / "archive" / "metadata_1.4.json").read_text(encoding="utf-8"))
    assert card["model_version"] == "1.4" and card["model_sha256"] == metadata["model_sha256"]
    assert card["targets"] == scorecard_v14.targets(card)  # the table follows from the numbers in the same file
    assert [(line["number"], line["verdict"]) for line in card["targets"]] == [
        (1, "PASS"),  # two evaluation sets, disjoint by registered domain
        (2, "PASS"),  # model 1.3 scored on both first
        (3, "PASS"),  # sigmoid: isotonic gains 0.0003 of log loss, 0.0010 is asked
        (4, "PASS"),  # the rate of every crawl month
        (5, "PASS"),  # hold-out of v1.4: 0.41 points fewer false alarms, recall 2.91 points above 1.3
        (6, "PASS"),  # the targeted sets keep the limits of v1.3 (the Blogspot set had a part in a choice: amendment 2)
        (7, "NOT VERIFIED"),  # the build and the suite answer that one (docs/PROGRESS.md, final audit)
        (8, "PASS"),  # December: 1.45% of crawled pages at High (limit 2.0%)
        (9, "PASS"),  # December: recall 4.30 points above 1.3 at its 113 false alarms (1.0 asked)
        (10, "PASS"),  # December: PR-AUC 0.8923 against 0.8654
        (11, "PASS"),  # December: recall at its own threshold 2.54 points above 1.3 (2.0 below allowed)
    ]
    assert len(card["holdout_uses"]) == 1 and card["holdout_uses"][0]["recipe_sha256"] == card["recipe_sha256"]


@needs_archive
def test_what_release_14_said_about_december_was_beyond_chance_and_the_newest_links_were_hard():
    december = _card()["december"]
    assert december["recall_at_those"]["low"] > 0.01 and december["pr_auc"]["low"] > 0 and december["legitimate_at_high"]["high"] < 0
    late, known = december["phishing_first_listed_after_october"], december["phishing_listed_by_october"]
    assert late["rows"] + known["rows"] == december["phishing"] == 1_417 and december["bare_phishing"]["rows"] == 1_073
    assert late["new_at_those"] / late["rows"] < 0.40 < 0.80 < known["new_at_those"] / known["rows"]
