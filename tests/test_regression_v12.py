"""The scorecard of release 1.2 as a record.

Until v1.3 this file held the limits that the saved model had to keep; they moved, unchanged, to
``test_regression_v13.py`` when model 1.3 became the saved model. What stays here is what belongs to
release 1.2 alone: its scorecard with the verdict of every target, as it was written at release and
archived (``reports/archive/v1.2/``). Model 1.2 itself can still be run from the archive
(``scripts/rollback_check.py``).
"""

from __future__ import annotations

import json

import pytest

from phishguard import config, scorecard_v12

V10 = json.loads(config.BASELINE_V10_PATH.read_text(encoding="utf-8"))
V11 = json.loads(config.BASELINE_V11_PATH.read_text(encoding="utf-8"))
V12 = json.loads(config.BASELINE_V12_PATH.read_text(encoding="utf-8"))
ARCHIVED = config.REPORTS_DIR / "archive" / "v1.2" / f"{scorecard_v12.SCORECARD_STEM}.json"

needs_archive = pytest.mark.skipif(not ARCHIVED.is_file(), reason="this copy has no archived scorecard of release 1.2")


@pytest.fixture(scope="module")
def card() -> dict:
    return json.loads(ARCHIVED.read_text(encoding="utf-8"))


@needs_archive
def test_the_archived_scorecard_is_that_of_model_12_and_its_table_follows_from_its_numbers(card):
    assert card["model_version"] == "1.2" and card["model_sha256"] == V12["model_sha256"]
    assert card["targets"] == scorecard_v12.targets(scorecard_v12.summary(card), V11, V10)


@needs_archive
def test_release_12_met_six_of_its_eleven_targets(card):
    # docs/EVALUATION.md, section 15. Nothing here may change: it is what was released.
    assert [line["verdict"] for line in card["targets"]] == [
        "PASS",  # 1 new hold-out: legitimate URLs at High, 2.30% (limit 2.5%)
        "FAIL",  # 2 new hold-out: crawled home pages at High, 2.65% (limit 2.5%)
        "FAIL",  # 3 new hold-out: PR-AUC 0.9569, 0.0107 above v1.1 (wanted 0.015)
        "FAIL",  # 4 new hold-out: recall 3.56 points above v1.1 at equal false alarms (wanted 5)
        "PASS",  # 5 validation false-positive rate 0.72%
        "FAIL",  # 6 validation recall 73.71% (limit 74.35%): the long-tail limit sets the threshold, D-069
        "PASS",  # 7 legitimate internationalised names at High 7.09%
        "PASS",  # 8 look-alikes 118 of 118
        "PASS",  # 9 hosted phishing 78 of 78
        "FAIL",  # 10 Blogspot country set 75% (wanted 95%), D-075
        "PASS",  # 11 sign-in set 2.27% and 5.23%
    ]


@needs_archive
def test_one_recipe_saw_the_hold_out_of_v12_and_every_error_is_in_one_column(card):
    assert len(card["holdout_uses"]) == 1 and card["holdout_uses"][0]["recipe_sha256"] == card["recipe_sha256"]
    versus = card["holdout"]["against_v11"]
    for kind in ("false_alarms", "misses"):  # every error of either release is in exactly one column
        entry = versus[kind]
        assert entry["repaired"] + entry["kept"] == entry["v1.1"] and entry["kept"] + entry["new"] == entry["v1.2"]
    assert versus["false_alarms"]["v1.2"] == card["holdout"]["operating"]["fp"]
    assert versus["misses"]["v1.2"] == card["holdout"]["operating"]["fn"]


@needs_archive
def test_the_frozen_baseline_of_v13_holds_the_numbers_of_that_scorecard(card):
    # the hold-out of v1.2 is "H12" in v1.3: the same model on the same rows
    then, now = card["holdout"], V12["validation_h12"]
    assert then["operating"]["fp"] == now["confusion"]["fp"] and then["operating"]["fn"] == now["confusion"]["fn"]
    for name in ("legit_signin", "lookalike_tricks", "hosted_phishing", "legit_idn", "blogspot_country"):
        saved, frozen = card["targeted"][name], V12["targeted"][name]
        assert (saved["high"], saved["medium"], saved["low"]) == (frozen["high"], frozen["medium"], frozen["low"]), name
