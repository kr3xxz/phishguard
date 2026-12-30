"""The release scorecard of v1.7: the targets of docs/BRIEF_V1_7.md, section 5, decided at their limits."""

from __future__ import annotations

import copy

import numpy as np
import pytest

from phishguard import model, scorecard_v17
from phishguard.model import TrainedModel


def _part(high: float, medium_or_high: float) -> dict:
    return {"rows": 100, "high": high, "medium_or_high": medium_or_high}


SUMMARY = {
    "g": {"endings": {"1.6": _part(0.33, 0.80), "1.7": _part(0.23, 0.80), "rule_applied": 40},
          "pages": {"1.6": _part(0.03, 0.15), "1.7": _part(0.03, 0.15), "rule_applied": 3},
          "phishing": {"1.6": _part(0.54, 0.80), "1.7": _part(0.53, 0.79), "rule_applied": 1},
          "phishing_under": {"1.6": _part(0.76, 0.99), "1.7": _part(0.75, 0.99), "rule_applied": 1}},
    "test": {"1.6": {"recall": 0.708, "fpr": 0.0034}, "1.7": {"recall": 0.703, "fpr": 0.0025}},
    "older": {"rows": 1000, "1.6": 0.738, "1.7": 0.733},
    "validation": {"1.6": 0.6985, "1.7": 0.6885},
    "fixed": {"worse": []},
    "note": {"rows": 41, "with_note": 41, "blaming": 0},
}


def _verdicts(summary) -> list[str]:
    return [row["verdict"] for row in scorecard_v17.targets(summary)]


def test_every_target_at_its_limit_passes_and_10_and_11_are_answered_elsewhere():
    assert _verdicts(SUMMARY) == ["PASS"] * 9 + ["NOT VERIFIED"] * 2 + ["PASS"]


@pytest.mark.parametrize(("path", "value", "number"), [
    (("g", "endings", "1.7", "high"), 0.2301, 1),  # 9.99 points
    (("g", "endings", "1.7", "medium_or_high"), 0.8001, 2),
    (("g", "pages", "1.7", "high"), 0.0301, 3),
    (("g", "phishing", "1.7", "high"), 0.5299, 4),  # 1.01 points
    (("g", "phishing", "1.7", "medium_or_high"), 0.7899, 4),
    (("g", "phishing_under", "1.7", "high"), 0.7499, 5),
    (("test", "1.7", "recall"), 0.7029, 6),  # 0.51 points
    (("older", "1.7"), 0.7329, 7),
    (("validation", "1.7"), 0.6884, 8),
])
def test_a_hair_beyond_a_limit_fails_that_target_and_no_other(path, value, number):
    summary = copy.deepcopy(SUMMARY)
    place = summary
    for key in path[:-1]:
        place = place[key]
    place[path[-1]] = value
    verdicts = _verdicts(summary)
    assert verdicts[number - 1] == "FAIL" and verdicts.count("FAIL") == 1


@pytest.mark.parametrize("change", [{"fixed": {"worse": ["lookalike_unlisted"]}}, {"note": {"rows": 41, "with_note": 40, "blaming": 0}},
                                    {"note": {"rows": 41, "with_note": 41, "blaming": 1}}, {"note": {"rows": 0, "with_note": 0, "blaming": 0}}])
def test_a_worse_count_a_missing_note_or_a_reason_about_the_ending_fails(change):
    assert "FAIL" in _verdicts({**SUMMARY, **change})


def _tiny(version: str, known) -> TrainedModel:
    class Calibrator:
        def predict_proba(self, frame):
            return np.column_stack([np.full(len(frame), 0.5), np.full(len(frame), 0.5)])
    return TrainedModel(pipeline=None, calibrator=Calibrator(), threshold=0.8, threshold_low=0.4, calibration="sigmoid", version=version, known=known)


@pytest.mark.parametrize(("version", "known", "message"), [("1.6", {"a.xyz"}, "judges model 1.7"), ("1.7", None, "has to carry")])
def test_the_scorecard_judges_model_17_with_its_list_and_nothing_else(monkeypatch, tmp_path, version, known, message):
    monkeypatch.setattr(model, "load_model", lambda model_dir=None: (_tiny(version, known), {"model_sha256": "x"}))
    with pytest.raises(ValueError, match=message):
        scorecard_v17.run_release(tmp_path, tmp_path)
    assert not list(tmp_path.iterdir())  # nothing is written and nothing is put on the record


def test_with_and_without_the_list_gives_the_list_back():
    trained = _tiny("1.7", {"a.xyz"})
    import pandas as pd

    from phishguard.features import build_feature_frame
    frame = build_feature_frame(["https://a.xyz/"])
    frame.insert(0, "url", ["https://a.xyz/"])
    with_list, without = scorecard_v17.with_and_without(trained, frame)
    assert len(with_list) == len(without) == 1 and trained.known == {"a.xyz"}
