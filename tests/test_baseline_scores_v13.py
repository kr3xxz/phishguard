"""What model 1.2 said about every row of the fresh hold-out of v1.3, frozen before v1.3 changed a feature.

Model 1.2 cannot be run under the v1.3 code once a feature value that it reads has changed, and the
comparison of the two releases row by row (which errors were repaired, which are new) needs its
verdicts. They were saved by ``scripts/freeze_baseline_scores_v13.py`` in Phase A, before the first
change to the feature code. The file holds row numbers, probabilities and risk levels; no URL.
"""

from __future__ import annotations

import json

import pandas as pd
import pytest

from phishguard import config, data, scorecard_v13
from phishguard.integrity import sha256_file

PATH = config.BASELINE_V12_SCORES_PATH


def test_the_file_is_pinned_and_holds_numbers_and_levels_only():
    assert config.BASELINE_V12_SCORES_SHA256 and sha256_file(PATH) == config.BASELINE_V12_SCORES_SHA256
    frame = pd.read_csv(PATH)
    assert list(frame.columns) == ["row", "probability", "risk_level"]
    assert frame["row"].tolist() == list(range(config.HOLDOUT_V13_ROWS))
    assert frame["probability"].between(0, 1).all() and set(frame["risk_level"]) == {"High", "Medium", "Low"}
    assert "http" not in PATH.read_text(encoding="utf-8") and "/" not in PATH.read_text(encoding="utf-8")


def test_the_levels_follow_the_probabilities():
    frame = pd.read_csv(PATH)
    lowest = frame.groupby("risk_level")["probability"].min()
    highest = frame.groupby("risk_level")["probability"].max()
    assert highest["Low"] < lowest["Medium"] <= highest["Medium"] < lowest["High"]


def test_the_levels_are_served_in_row_order_and_a_changed_file_is_refused(tmp_path, monkeypatch):
    levels = scorecard_v13.baseline_levels()
    assert len(levels) == config.HOLDOUT_V13_ROWS and set(levels) == {"High", "Medium", "Low"}
    changed = tmp_path / PATH.name
    changed.write_bytes(PATH.read_bytes().replace(b"High", b"Low", 1))
    monkeypatch.setattr(config, "BASELINE_V12_SCORES_PATH", changed)
    with pytest.raises(ValueError, match="not the frozen file"):
        scorecard_v13.baseline_levels()


@pytest.mark.skipif(not (config.PROCESSED_DIR / "holdout_v13.csv").is_file(), reason="run `phishguard data` first")
def test_the_saved_verdicts_reproduce_the_frozen_baseline():
    baseline = json.loads(config.BASELINE_V12_PATH.read_text(encoding="utf-8"))["holdout"]["confusion"]
    labels = data.load_table("holdout_v13")["label"].to_numpy()
    high = (pd.read_csv(PATH)["risk_level"] == "High").to_numpy()
    assert int((high & (labels == 1)).sum()) == baseline["tp"] and int((high & (labels == 0)).sum()) == baseline["fp"]
    assert int((~high & (labels == 1)).sum()) == baseline["fn"] and int((~high & (labels == 0)).sum()) == baseline["tn"]
