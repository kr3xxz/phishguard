"""What model 1.1 said about every row of the fresh hold-out of v1.2, frozen before v1.2 changed a feature.

Model 1.1 cannot be run under the v1.2 code once a feature value that it reads has changed, and the
comparison of the two releases row by row (which errors were repaired, which are new) needs its
verdicts. They were saved by ``scripts/freeze_baseline_scores_v12.py`` in Phase C, before the first
change to the feature code. The file holds row numbers, probabilities and risk levels; no URL.
"""

from __future__ import annotations

import json

import pandas as pd
import pytest

from phishguard import config, data
from phishguard.integrity import sha256_file

PATH = config.BASELINE_V11_SCORES_PATH


def test_the_file_is_pinned_and_holds_numbers_and_levels_only():
    assert sha256_file(PATH) == config.BASELINE_V11_SCORES_SHA256
    frame = pd.read_csv(PATH)
    assert list(frame.columns) == ["row", "probability", "risk_level"]
    assert frame["row"].tolist() == list(range(config.HOLDOUT_V12_ROWS))
    assert frame["probability"].between(0, 1).all() and set(frame["risk_level"]) == {"High", "Medium", "Low"}
    assert "http" not in PATH.read_text(encoding="utf-8") and "/" not in PATH.read_text(encoding="utf-8")


def test_the_levels_follow_the_probabilities():
    frame = pd.read_csv(PATH)
    lowest = frame.groupby("risk_level")["probability"].min()
    highest = frame.groupby("risk_level")["probability"].max()
    assert highest["Low"] < lowest["Medium"] <= highest["Medium"] < lowest["High"]


@pytest.mark.skipif(not (config.PROCESSED_DIR / "holdout_v12.csv").is_file(), reason="run `phishguard data` first")
def test_the_saved_verdicts_reproduce_the_frozen_baseline():
    baseline = json.loads(config.BASELINE_V11_PATH.read_text(encoding="utf-8"))["holdout"]["confusion"]
    labels = data.load_table("holdout_v12")["label"].to_numpy()
    high = (pd.read_csv(PATH)["risk_level"] == "High").to_numpy()
    assert int((high & (labels == 1)).sum()) == baseline["tp"] and int((high & (labels == 0)).sum()) == baseline["fp"]
    assert int((~high & (labels == 1)).sum()) == baseline["fn"] and int((~high & (labels == 0)).sum()) == baseline["tn"]
