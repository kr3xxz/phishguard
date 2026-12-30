"""The scorecard of release 1.5 as a record.

Until v1.6 this file held the limits that the saved model had to keep; they moved to
``test_regression_v16.py`` when model 1.6 became the saved model. What stays here is what belongs to
release 1.5 alone: its scorecard with the verdict of every target, as it was archived
(``reports/archive/v1.5/``), and its two analyses. Model 1.5 itself can still be run from the archive
(``scripts/rollback_check.py``).
"""

from __future__ import annotations

import json

import pytest

from phishguard import config, scorecard_v15

ARCHIVE = config.REPORTS_DIR / "archive" / "v1.5"

needs_archive = pytest.mark.skipif(not (ARCHIVE / f"{scorecard_v15.SCORECARD_STEM}.json").is_file() or not (config.MODELS_DIR / "archive" / "metadata_1.5.json").is_file(),
                                   reason="this copy has no archive of release 1.5")


def _read(name: str) -> dict:
    return json.loads((ARCHIVE / name).read_text(encoding="utf-8"))


def _card() -> dict:
    return _read(f"{scorecard_v15.SCORECARD_STEM}.json")


@needs_archive
def test_the_archived_scorecard_is_that_of_model_15_and_keeps_every_verdict():
    card, metadata = _card(), json.loads((config.MODELS_DIR / "archive" / "metadata_1.5.json").read_text(encoding="utf-8"))
    assert card["model_version"] == "1.5" and card["model_sha256"] == metadata["model_sha256"]
    assert card["targets"] == scorecard_v15.targets(card)  # the table follows from the numbers in the same file
    assert [(line["number"], line["verdict"]) for line in card["targets"]] == [
        (1, "PASS"),  # E: 10,723 rows, frozen by its hash
        (2, "PASS"),  # model 1.4 scored first
        (3, "PASS"),  # E: 57.63% against 50.81% at the 117 false alarms of 1.4 (1.5 points asked)
        (4, "PASS"),  # E: PR-AUC 0.9090 against 0.8875
        (5, "FAIL"),  # E: 127 of 6,291 ordinary pages at High, 125 were allowed
        (6, "PASS"),  # E: 59.12% against 50.79% at each model's own threshold
        (7, "PASS"),  # M: 64.05% against 42.50%
        (8, "PASS"),  # S: 9.84% of ordinary sites at High against 86.78%
        (9, "FAIL"),  # S: phishing 50.19% against 97.23%, which 1.4 got by calling nearly everything phishing
        (10, "FAIL"),  # 17 typing errors of names on no brand list are Low (1.4: 20)
        (11, "FAIL"),  # Blogspot 27 against 30, unlisted look-alikes 96 against 97
        (12, "PASS"),  # validation recall 69.85% against 70.69%
        (13, "NOT VERIFIED"),  # the build and the suite answer that one (docs/PROGRESS.md, final audit)
    ]
    assert len(card["holdout_uses"]) == 1 and card["holdout_uses"][0]["recipe_sha256"] == card["recipe_sha256"]


@needs_archive
def test_what_release_15_gained_was_beyond_chance_and_mostly_three_endings():
    """Decision D-122; v1.6 found the reason (``scripts/analyze_endings_v16.py``)."""
    e, gain = _card()["e"], _read("v15_gain.json")
    assert e["phishing"] == 4_432 and e["false_alarms_of_the_old_model"] == 117
    assert e["recall_at_those"]["low"] > 0.03 and e["pr_auc"]["low"] > 0.015 and e["recall_at_own_threshold"]["low"] > 0.07
    assert e["legitimate_at_high"]["low"] < 0 < e["legitimate_at_high"]["high"]
    everything, rest = gain["gain"]["all"], gain["gain"]["without the three endings"]
    assert gain["model_sha256"] == _card()["model_sha256"]
    assert everything["new"] - everything["old"] > 0.06 and 0 < rest["new"] - rest["old"] < 0.02
    assert all(gain["gain"][ending]["new"] < 0.10 for ending in ("com", "net", "org"))
    pro = gain["ordinary"]["pro"]
    assert pro["sites"] == 59 and round(pro["old"] * 59) == 3 and round(pro["new"] * 59) == 20


@needs_archive
def test_with_15_a_look_alike_with_an_ordinary_page_was_mostly_medium():
    """Decision D-125, and the reason for the rule of v1.6 (D-127)."""
    kinds = _read("v15_lookalike_paths.json")["look-alike spellings"]["all"]
    assert kinds["ordinary"]["hosts"] == 84 and kinds["ordinary"]["addresses"] == 4_200
    assert kinds["ordinary"]["1.5"]["Low"] == 0 and kinds["ordinary"]["1.4"]["Low"] > 0.6 and kinds["ordinary"]["1.5"]["High"] < 0.3
    assert kinds["phishing"]["1.5"]["High"] > 0.98 and kinds["bare"]["1.5"]["High"] > 0.9
