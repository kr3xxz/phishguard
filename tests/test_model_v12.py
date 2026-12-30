"""Model code of v1.2: the long-tail guard of the two thresholds (decision D-069)."""

from __future__ import annotations

import numpy as np
import pandas as pd
import pytest

# additions, holdout and longtail are imported here, before any test replaces a folder of config:
# their functions take the data folder as a default argument, which is bound when the module loads.
from phishguard import additions, config, holdout, longtail, model  # noqa: F401

SETTINGS = dict(C=1.0, min_df=1, tld_min_frequency=1, calibration="sigmoid")


def _split(tiny_frame):
    held = tiny_frame["domain"].isin(tiny_frame["domain"].drop_duplicates().sample(frac=0.25, random_state=0))
    return tiny_frame[~held].reset_index(drop=True), tiny_frame[held].reset_index(drop=True)


def _hard_long_tail(validation: pd.DataFrame) -> pd.DataFrame:
    """A long-tail set on which the model is wrong: URLs that look like the tiny phishing rows are
    legitimate here (the model will score them high), next to the easy legitimate rows and a few
    phishing rows."""
    looks_bad = validation[validation["label"] == 1].assign(label=np.int8(0))
    easy = validation[validation["label"] == 0]
    phishing = validation[validation["label"] == 1].head(10)
    return pd.concat([looks_bad, easy, phishing], ignore_index=True)


def test_the_limits_of_the_long_tail_guard_are_those_of_the_decision():
    # v1.2 set them to 2% and 10% (decision D-069). v1.3 moved the first to 1.5% by the rule of its
    # brief and with a table of what every option means (decision D-094); the second is unchanged.
    assert (config.LONG_TAIL_FPR, config.LONG_TAIL_MEDIUM_FPR) == (0.015, 0.10)


def test_the_long_tail_guard_raises_high_until_the_allowed_share_of_its_legitimate_urls_is_flagged(tiny_frame):
    # the allowed share was 2% in v1.2 and is 1.5% since v1.3 (decision D-094); the mechanism is the same
    train, validation = _split(tiny_frame)
    plain = model.fit_final(train, validation, **SETTINGS)
    long_tail = _hard_long_tail(validation)
    guarded = model.fit_final(train, validation, **SETTINGS, long_tail=long_tail)
    legitimate = guarded.probabilities(long_tail)[long_tail["label"].to_numpy() == 0]
    assert guarded.threshold > plain.threshold
    assert (legitimate >= guarded.threshold).mean() <= config.LONG_TAIL_FPR
    # the lowest such threshold: at the next lower score of a legitimate URL the limit would be broken
    next_lower = legitimate[legitimate < guarded.threshold].max()
    assert (legitimate >= next_lower).mean() > config.LONG_TAIL_FPR


def test_the_long_tail_guard_raises_medium_until_ten_percent_are_flagged(tiny_frame):
    train, validation = _split(tiny_frame)
    plain = model.fit_final(train, validation, **SETTINGS)
    long_tail = _hard_long_tail(validation)
    guarded = model.fit_final(train, validation, **SETTINGS, long_tail=long_tail)
    legitimate = guarded.probabilities(long_tail)[long_tail["label"].to_numpy() == 0]
    assert plain.threshold_low < guarded.threshold_low <= guarded.threshold
    assert (legitimate >= guarded.threshold_low).mean() <= 0.10
    next_lower = legitimate[legitimate < guarded.threshold_low].max()
    assert (legitimate >= next_lower).mean() > 0.10


def test_the_guard_records_what_it_did(tiny_frame):
    train, validation = _split(tiny_frame)
    plain = model.fit_final(train, validation, **SETTINGS)
    long_tail = _hard_long_tail(validation)
    guarded = model.fit_final(train, validation, **SETTINGS, long_tail=long_tail)
    record = guarded.details["long_tail_guard"]
    legitimate = guarded.probabilities(long_tail)[long_tail["label"].to_numpy() == 0]
    assert record["rows"] == len(legitimate) == int((long_tail["label"] == 0).sum())
    assert record["high"] == {
        "max_rate": config.LONG_TAIL_FPR, "rate": float((legitimate >= guarded.threshold).mean()),
        "threshold_alone": guarded.threshold, "threshold_without": plain.threshold, "binds": True,
    }
    assert record["medium"] == {
        "max_rate": 0.10, "rate": float((legitimate >= guarded.threshold_low).mean()),
        "threshold_alone": guarded.threshold_low, "threshold_without": plain.threshold_low, "binds": True,
    }
    assert "long_tail_guard" not in plain.details


def test_a_long_tail_set_that_the_model_reads_well_changes_nothing(tiny_frame):
    train, validation = _split(tiny_frame)
    plain = model.fit_final(train, validation, **SETTINGS)
    guarded = model.fit_final(train, validation, **SETTINGS, long_tail=validation)  # the validation rows themselves
    assert (guarded.threshold, guarded.threshold_low) == (plain.threshold, plain.threshold_low)
    record = guarded.details["long_tail_guard"]
    assert record["high"]["binds"] is False and record["medium"]["binds"] is False
    assert record["high"]["threshold_alone"] <= plain.threshold and record["high"]["rate"] <= 0.02


def test_the_long_tail_guard_and_the_guard_of_v11_both_hold(tiny_frame):
    train, validation = _split(tiny_frame)
    long_tail = _hard_long_tail(validation)
    everyone = np.ones(len(validation), dtype=bool)
    only_tail = model.fit_final(train, validation, **SETTINGS, long_tail=long_tail)
    only_v11 = model.fit_final(train, validation, **SETTINGS, guard=(everyone, 0.0))
    both = model.fit_final(train, validation, **SETTINGS, guard=(everyone, 0.0), long_tail=long_tail)
    labels = validation["label"].to_numpy()
    assert (both.probabilities(validation)[labels == 0] >= both.threshold).sum() == 0  # the limit of v1.1: nobody
    tail = both.probabilities(long_tail)[long_tail["label"].to_numpy() == 0]
    assert (tail >= both.threshold).mean() <= 0.02  # the limit of v1.2
    assert both.threshold == max(only_tail.threshold, only_v11.threshold)
    # "without" means: what the limits on the validation split alone would give
    assert both.details["long_tail_guard"]["high"]["threshold_without"] == only_v11.threshold


def test_training_names_the_tables_it_needs_and_refuses_to_start_without_them(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "PROCESSED_DIR", tmp_path)
    # v1.3 added the second long-tail validation set to what training needs (tests/test_model_v13.py)
    needed = ["train.csv", "validation.csv", "train_additions.csv", "train_additions_v12.csv", "holdout.csv"]
    assert model.missing_training_tables()[:5] == needed
    for name in [*needed[:-1], *model.missing_training_tables()[5:]]:
        (tmp_path / name).write_text("url,label,source,domain\n", encoding="utf-8")
    assert model.missing_training_tables() == ["holdout.csv"]  # the long-tail validation set
    with pytest.raises(FileNotFoundError, match=r"holdout\.csv.*run `phishguard data` first"):
        model.train_and_save(model_dir=tmp_path / "model", reports_dir=tmp_path / "reports", figures_dir=tmp_path / "figures")
    assert not (tmp_path / "model").exists()
    (tmp_path / "holdout.csv").write_text("url,label,source,domain\n", encoding="utf-8")
    assert model.missing_training_tables() == []


def test_a_long_tail_set_without_legitimate_urls_is_refused(tiny_frame):
    train, validation = _split(tiny_frame)
    only_phishing = validation[validation["label"] == 1].reset_index(drop=True)
    with pytest.raises(ValueError, match="no legitimate URL"):
        model.fit_final(train, validation, **SETTINGS, long_tail=only_phishing)
