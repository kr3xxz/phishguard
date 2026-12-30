"""Model code of v1.3: the long-tail limit is read on both long-tail validation sets, and the
thresholds that another limit would give can be computed from the same probabilities (item 5)."""

from __future__ import annotations

import numpy as np
import pandas as pd
import pytest

# imported before any test replaces a folder of config (see test_model_v12.py)
from phishguard import additions, config, holdout, longtail, model  # noqa: F401
from phishguard.evaluate import threshold_at_fpr
from phishguard.features import registered_domain

SETTINGS = dict(C=1.0, min_df=1, tld_min_frequency=1, calibration="sigmoid")


def _split(tiny_frame):
    held = tiny_frame["domain"].isin(tiny_frame["domain"].drop_duplicates().sample(frac=0.25, random_state=0))
    return tiny_frame[~held].reset_index(drop=True), tiny_frame[held].reset_index(drop=True)


def _hard_long_tail(validation: pd.DataFrame) -> pd.DataFrame:
    looks_bad = validation[validation["label"] == 1].assign(label=np.int8(0))
    return pd.concat([looks_bad, validation[validation["label"] == 0], validation[validation["label"] == 1].head(10)], ignore_index=True)


def _write(path, rows: list[tuple[str, int, str]]) -> None:
    frame = pd.DataFrame(rows, columns=["url", "label", "source"])
    frame["domain"] = frame["url"].map(registered_domain)
    frame.to_csv(path, index=False, encoding="utf-8", lineterminator="\n")


def test_the_long_tail_limit_is_read_on_both_long_tail_validation_sets(tmp_path):
    # the tables of model 1.3; since v1.4 they are training data and two others limit the thresholds (D-112)
    assert model.LONG_TAIL_TABLES_V13 == ("holdout", "holdout_v12")
    _write(tmp_path / "holdout.csv", [("https://www.example.org/", 0, "commoncrawl"), ("http://198.51.100.7/login.php", 1, "phishing_database")])
    _write(tmp_path / "holdout_v12.csv", [("https://shop.example.net/", 0, "commoncrawl")])
    frame = model.load_long_tail(tmp_path, popular=None, tables=model.LONG_TAIL_TABLES_V13)
    assert frame["url"].tolist() == ["https://www.example.org/", "http://198.51.100.7/login.php", "https://shop.example.net/"]
    assert frame["label"].tolist() == [0, 1, 0] and frame["n_subdomains"].tolist() == [0.0, 0.0, 1.0]
    assert list(frame.index) == [0, 1, 2]


def test_training_needs_the_second_long_tail_validation_set_too(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "PROCESSED_DIR", tmp_path)
    assert "holdout_v12.csv" in model.TRAINING_TABLES and "holdout.csv" in model.TRAINING_TABLES
    # the evaluation sets of the live release take no part in training (v1.3: its hold-out, which is spent since)
    assert not {"holdout_v14.csv", "holdout_v14_december.csv"} & set(model.TRAINING_TABLES)
    for name in model.TRAINING_TABLES:
        if name != "holdout_v12.csv":
            (tmp_path / name).write_text("url,label,source,domain\n", encoding="utf-8")
    assert model.missing_training_tables() == ["holdout_v12.csv"]


def _probabilities(tiny_frame):
    train, validation = _split(tiny_frame)
    long_tail = _hard_long_tail(validation)
    trained = model.fit_final(train, validation, **SETTINGS, long_tail=long_tail)
    return trained, validation, long_tail


def test_the_thresholds_of_a_fitted_model_follow_from_its_probabilities_and_the_limits(tiny_frame):
    trained, validation, long_tail = _probabilities(tiny_frame)
    chosen = model.guarded_thresholds(
        validation["label"].to_numpy(), trained.probabilities(validation), None,
        long_tail["label"].to_numpy(), trained.probabilities(long_tail), config.LONG_TAIL_FPR, config.LONG_TAIL_MEDIUM_FPR,
    )
    assert (chosen["threshold"], chosen["threshold_low"]) == (trained.threshold, trained.threshold_low)
    assert chosen["long_tail_guard"] == trained.details["long_tail_guard"]


def test_a_looser_limit_gives_a_lower_threshold_and_no_limit_gives_that_of_the_validation_split(tiny_frame):
    trained, validation, long_tail = _probabilities(tiny_frame)
    labels, scores = validation["label"].to_numpy(), trained.probabilities(validation)
    tail_labels, tail_scores = long_tail["label"].to_numpy(), trained.probabilities(long_tail)

    def high(limit):
        return model.guarded_thresholds(labels, scores, None, tail_labels, tail_scores, limit, config.LONG_TAIL_MEDIUM_FPR)["threshold"]

    assert high(0.01) >= high(0.02) >= high(0.10) >= high(0.50)
    assert high(0.01) > high(0.50)
    plain = threshold_at_fpr(labels, scores, config.TARGET_FPR)
    assert high(None) == plain and high(1.0) == plain
    legitimate = tail_scores[tail_labels == 0]
    for limit in (0.01, 0.02, 0.10):
        assert (legitimate >= high(limit)).mean() <= limit


def test_the_limits_can_be_given_to_the_fit_and_default_to_the_configuration(tiny_frame, monkeypatch):
    train, validation = _split(tiny_frame)
    long_tail = _hard_long_tail(validation)
    default = model.fit_final(train, validation, **SETTINGS, long_tail=long_tail)
    looser = model.fit_final(train, validation, **SETTINGS, long_tail=long_tail, long_tail_limits=(0.30, 0.60))
    assert looser.threshold < default.threshold and looser.details["long_tail_guard"]["high"]["max_rate"] == 0.30
    monkeypatch.setattr(config, "LONG_TAIL_FPR", 0.30)
    monkeypatch.setattr(config, "LONG_TAIL_MEDIUM_FPR", 0.60)
    assert model.fit_final(train, validation, **SETTINGS, long_tail=long_tail).threshold == looser.threshold
    with pytest.raises(ValueError, match="no legitimate URL"):
        model.fit_final(train, validation, **SETTINGS, long_tail=validation[validation["label"] == 1].reset_index(drop=True))
