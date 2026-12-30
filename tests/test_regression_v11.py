"""Regression tests of the v1.1 release: the record it left behind.

While model 1.1 was the saved model, this file held its limits on the three targeted sets and the
URLs of its Definition of Done. Those limits stand; since v1.2 they are tested on the saved model of
the current release, in ``test_regression_v12.py``. What stays here is the scorecard that v1.1 was
released with, held against the archived model and the frozen baseline.
"""

from __future__ import annotations

import json

import pytest

from phishguard import config, scorecard

BASELINE = json.loads(config.BASELINE_V10_PATH.read_text(encoding="utf-8"))
V11 = json.loads(config.BASELINE_V11_PATH.read_text(encoding="utf-8"))
SCORECARD_PATH = config.REPORTS_DIR / f"{scorecard.SCORECARD_STEM}.json"
ARCHIVED_METADATA = config.MODELS_DIR / "archive" / "metadata_1.1.json"


def test_the_saved_scorecard_of_v11_belongs_to_the_archived_model_and_keeps_every_verdict():
    if not SCORECARD_PATH.is_file() or not ARCHIVED_METADATA.is_file():
        pytest.skip("needs the scorecard of v1.1 in reports/ and the archived model 1.1")
    card = json.loads(SCORECARD_PATH.read_text(encoding="utf-8"))
    metadata = json.loads(ARCHIVED_METADATA.read_text(encoding="utf-8"))
    assert card["model_version"] == "1.1" and card["model_sha256"] == metadata["model_sha256"] == V11["model_sha256"]
    # the table follows from the numbers in the same file
    assert card["targets"] == scorecard.targets(scorecard.summary(card), BASELINE)
    # and the numbers are those of the baseline that v1.2 froze from the same model
    for name in config.TARGETED_SETS:
        saved, frozen = card["targeted"][name], V11["targeted"][name]
        assert (saved["high"], saved["medium"], saved["low"]) == (frozen["high"], frozen["medium"], frozen["low"]), name
    # Six targets met. The seventh is a recorded FAIL (decision D-061): the hold-out PR-AUC is more
    # than 0.02 below validation, as it is for v1.0. v1.2 retries that target on a new hold-out.
    assert [line["verdict"] for line in card["targets"]] == ["PASS"] * 6 + ["FAIL"]
    # one recipe has seen the hold-out of v1.1, and it is the one this scorecard was written for
    assert len(card["holdout_uses"]) == 1 and card["holdout_uses"][0]["recipe_sha256"] == card["recipe_sha256"]
