"""Training code of v1.4: the spent hold-outs as training data, the rate of each month, the calibration rule.

``docs/BRIEF_V1_4.md``, section 6.4. The recipe of model 1.3 has to stay readable from the live code,
because the comparison with 1.3 and its archive are checked against it.
"""

from __future__ import annotations

import numpy as np
import pandas as pd
import pytest

from phishguard import additions, config, data, holdout, longtail, model  # noqa: F401  (see test_model_v12.py)
from phishguard.features import registered_domain

SETTINGS = dict(C=1.0, min_df=1, tld_min_frequency=1, calibration="sigmoid")
EVALUATION = {"holdout_v14", "holdout_v14_december"}


def _write(path, rows: list[tuple[str, int, str]]) -> None:
    frame = pd.DataFrame(rows, columns=["url", "label", "source"])
    frame["domain"] = frame["url"].map(registered_domain)
    frame.to_csv(path, index=False, encoding="utf-8", lineterminator="\n")


# --------------------------------------------------------------------------------------------------
# which table plays which part
# --------------------------------------------------------------------------------------------------


def test_the_two_spent_hold_outs_are_fitted_on_and_two_other_months_limit_the_thresholds():
    assert data.TRAINING_ADDITIONS_V14 == ("train_additions", "train_additions_v12", "holdout", "holdout_v12") == data.TRAINING_ADDITIONS[:4]
    assert model.LONG_TAIL_TABLES == ("holdout_v13", "longtail_august")
    assert not set(data.TRAINING_ADDITIONS) & set(model.LONG_TAIL_TABLES)  # nothing is fitted on and measured on
    everything = {name.removesuffix(".csv") for name in model.TRAINING_TABLES}
    assert everything == {"train", "validation", *data.TRAINING_ADDITIONS, *model.LONG_TAIL_TABLES}
    assert not everything & (EVALUATION | {"test"})


def test_the_training_frame_has_every_part_once_and_the_parts_of_1_3_can_still_be_asked_for(tmp_path):
    for number, name in enumerate(("train", *data.TRAINING_ADDITIONS, "holdout_v13", *EVALUATION)):
        _write(tmp_path / f"{name}.csv", [(f"https://site{number}.org/", 0, name)])
    frame = data.load_training_frame(tmp_path, popular=None)
    assert frame["source"].tolist() == ["train", *data.TRAINING_ADDITIONS]
    of_13 = data.load_training_frame(tmp_path, popular=None, additions=data.TRAINING_ADDITIONS_V13)
    assert of_13["source"].tolist() == ["train", "train_additions", "train_additions_v12"]
    assert data.load_training_frame(tmp_path, popular=None, additions=data.TRAINING_ADDITIONS_V14)["source"].tolist() == ["train", *data.TRAINING_ADDITIONS_V14]


def test_the_long_tail_data_says_which_month_a_page_is_from(tmp_path):
    _write(tmp_path / "holdout_v13.csv", [("https://a.org/", 0, "commoncrawl"), ("https://n.org/x/y", 0, "gdelt_2026"), ("http://b.top/", 1, "phishing_database")])
    _write(tmp_path / "longtail_august.csv", [("https://c.org/", 0, "commoncrawl")])
    frame = model.load_long_tail(tmp_path, popular=None)
    assert frame["month"].tolist() == ["2026-09", "2026-09", "2026-09", "2026-08"] and list(frame.index) == [0, 1, 2, 3]
    months = model.month_masks(frame)
    assert {name: mask.tolist() for name, mask in months.items()} == {"2026-08": [False, False, False, True], "2026-09": [True, False, False, False]}
    assert model.load_long_tail(tmp_path, popular=None, tables=("longtail_august",))["url"].tolist() == ["https://c.org/"]
    assert model.LONG_TAIL_TABLES_V13 == ("holdout", "holdout_v12")


# --------------------------------------------------------------------------------------------------
# the rate of every month is on record, and limits nothing (amendment 2 of the brief)
# --------------------------------------------------------------------------------------------------


def _scores():
    """Two months of crawled pages; the second is harder. Phishing scores high."""
    rng = np.random.default_rng(5)
    easy, hard, phishing = rng.beta(1, 9, 2_000), rng.beta(1, 4, 2_000), rng.beta(6, 2, 1_000)
    scores = np.concatenate([easy, hard, phishing])
    labels = np.concatenate([np.zeros(4_000, dtype=int), np.ones(1_000, dtype=int)])
    month = np.repeat(["a", "b", "p"], [2_000, 2_000, 1_000])
    return labels, scores, {"a": month == "a", "b": month == "b"}


def test_the_months_are_reported_and_do_not_move_a_threshold():
    labels, scores, months = _scores()
    easy = months["a"] | (labels == 1)  # the validation split is easier than both months, so that the long tail decides
    plain = model.guarded_thresholds(labels[easy], scores[easy], None, labels, scores, 0.015, 0.10)
    monthly = model.guarded_thresholds(labels[easy], scores[easy], None, labels, scores, 0.015, 0.10, tail_groups=months)
    assert (monthly["threshold"], monthly["threshold_low"]) == (plain["threshold"], plain["threshold_low"])
    record = monthly["long_tail_guard"]["high"]
    assert record["binds"] is True and record["rate"] <= 0.015
    for name, mask in months.items():
        assert record["months"][name] == {"rows": 2_000, "rate": pytest.approx(float((scores[mask] >= monthly["threshold"]).mean()))}
    assert record["months"]["b"]["rate"] > 0.015 > record["months"]["a"]["rate"]  # the average is kept, not every month
    assert "months" not in plain["long_tail_guard"]["high"]


def test_a_fit_reads_the_months_from_the_long_tail_data(tiny_frame):
    held = tiny_frame["domain"].isin(tiny_frame["domain"].drop_duplicates().sample(frac=0.25, random_state=0))
    train, validation = tiny_frame[~held].reset_index(drop=True), tiny_frame[held].reset_index(drop=True)
    tail = validation.assign(source="commoncrawl", month=np.where(np.arange(len(validation)) % 2, "2026-08", "2026-09"))
    trained = model.fit_final(train, validation, **SETTINGS, long_tail=tail, long_tail_limits=(0.05, 0.20))
    assert set(trained.details["long_tail_guard"]["high"]["months"]) == {"2026-08", "2026-09"}


# --------------------------------------------------------------------------------------------------
# calibration: a tie goes to sigmoid
# --------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("log_losses", "pr_aucs", "expected"),
    [
        ((0.23469, 0.23465), (0.9446, 0.9446), "sigmoid"),  # the near tie that changed a rebuilt model (D-096)
        ((0.23469, 0.23340), (0.9446, 0.9446), "isotonic"),
        ((0.23469, 0.23340), (0.9446, 0.9445), "sigmoid"),  # better probabilities, worse order
        ((0.23469, 0.23500), (0.9446, 0.9500), "sigmoid"),
    ],
)
def test_isotonic_needs_a_clear_margin_and_no_loss_of_ranking(tiny_frame, monkeypatch, log_losses, pr_aucs, expected):
    pipeline = model.build_pipeline("final", min_df=1, tld_min_frequency=1).fit(tiny_frame, tiny_frame["label"])
    losses, orders = iter(log_losses), iter(pr_aucs)
    monkeypatch.setattr(model, "log_loss", lambda *_: next(losses))
    monkeypatch.setattr(model, "average_precision_score", lambda *_: next(orders))
    method, table = model.choose_calibration(pipeline, tiny_frame, n_splits=3)
    assert method == expected and table["isotonic"]["pr_auc"] == pr_aucs[1]


def test_the_training_report_gives_the_rate_of_each_month():
    from phishguard import reporting

    def level(limit):
        return {"max_rate": limit, "rate": 0.012, "threshold_alone": 0.8, "threshold_without": 0.7, "binds": True,
                "months": {"2026-08": {"rows": 6_291, "rate": 0.011}, "2026-09": {"rows": 6_291, "rate": 0.015}}}

    metadata = {"threshold": 0.81, "threshold_low": 0.5, "target_fpr": 0.01, "medium_fpr": 0.05,
                "validation": {"medium_band": {"recall": 0.9, "fpr": 0.04}}, "long_tail_guard": {"rows": 13_859, "high": level(0.015), "medium": level(0.10)}}
    text = "\n".join(reporting.threshold_lines(metadata))
    assert "Crawled pages by month: 2026-08 1.10% of 6,291, 2026-09 1.50% of 6,291." in text and "1.5%" in text
