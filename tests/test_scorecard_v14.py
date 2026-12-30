"""The comparison of v1.4 with v1.3 on rows that neither has learned from (docs/BRIEF_V1_4.md, 2 and 6.5)."""

from __future__ import annotations

import copy

import numpy as np
import pytest

from phishguard import scorecard_v14 as card


def _rows(seed=0, better=0.0):
    rng = np.random.default_rng(seed)
    labels = np.repeat([0, 1], [3_000, 800])
    old = np.where(labels == 1, rng.beta(5, 2, 3_800), rng.beta(1, 6, 3_800))
    new = np.clip(old + np.where(labels == 1, better, 0.0) + rng.normal(0, 0.02, 3_800), 0, 1)
    return labels, old, new, np.where(labels == 0, rng.integers(0, 300, 3_800), -1)


def test_the_comparison_reads_recall_where_the_old_model_raises_its_own_number_of_false_alarms():
    labels, old, new, blocks = _rows(better=0.08)
    result = card.compare(labels, new, old, new_threshold=0.75, old_threshold=0.70, blocks=blocks, resamples=200)
    alarms = int(((old >= 0.70) & (labels == 0)).sum())
    assert result["false_alarms_of_the_old_model"] == alarms
    cut = np.sort(new[labels == 0])[::-1][alarms]
    assert result["recall_at_those"]["new"] == pytest.approx(float((new[labels == 1] > cut).mean()))
    cut = np.sort(old[labels == 0])[::-1][alarms]  # the old model is read the same way, not at its own threshold
    assert result["recall_at_those"]["old"] == pytest.approx(float((old[labels == 1] > cut).mean()))
    assert result["legitimate_at_high"]["new"] == pytest.approx(float((new[labels == 0] >= 0.75).mean()))
    for name in ("recall_at_those", "pr_auc", "legitimate_at_high", "recall_at_own_threshold"):
        part = result[name]
        assert part["difference"] == pytest.approx(part["new"] - part["old"]) and part["low"] <= part["difference"] <= part["high"]
    assert result["recall_at_those"]["low"] > 0 and result["pr_auc"]["low"] > 0  # a real gain shows as one


def test_a_model_compared_with_itself_shows_no_difference():
    labels, old, _, blocks = _rows()
    result = card.compare(labels, old, old, new_threshold=0.70, old_threshold=0.70, blocks=blocks, resamples=50)
    for name in ("recall_at_those", "pr_auc", "legitimate_at_high", "recall_at_own_threshold"):
        assert (result[name]["difference"], result[name]["low"], result[name]["high"]) == (0.0, 0.0, 0.0)


def _summary() -> dict:
    def tally(rows, high, medium=0):
        return {"rows": rows, "high": high, "medium": medium, "low": rows - high - medium, "errors": 0}

    return {
        "calibration": {"method": "sigmoid", "table": {"sigmoid": {"log_loss": 0.23, "pr_auc": 0.94}, "isotonic": {"log_loss": 0.2299, "pr_auc": 0.94}}},
        "months": {"2026-08": {"rate": 0.012, "low": 0.01, "high": 0.015}, "2026-12": {"rate": 0.013, "low": 0.01, "high": 0.017}},
        "holdout_v14": {"rows": 12_000, "legitimate_at_high": {"new": 0.012, "old": 0.0136}, "recall_at_those": {"new": 0.72, "old": 0.7134}},
        "targeted": {
            "new": {"legit_signin": tally(440, 9, 12), "lookalike_tricks": tally(118, 118), "hosted_phishing": tally(78, 78), "legit_idn": tally(437, 28, 82),
                    "tenant_names": {**tally(80, 76, 2), "caught": 40, "of": 40, "not_low": 38, "plain": 40}, "lookalike_unlisted": tally(128, 95, 12)},
            "blogspot": {"telltale_or_page": tally(30, 30), "bare_plain": tally(10, 0, 10)}, "unlisted_of_1_3": 95,
        },
        "december": {"rows": 7_722, "legitimate_at_high": {"new": 0.015, "old": 0.02}, "recall_at_those": {"new": 0.82, "old": 0.78, "difference": 0.04},
                     "pr_auc": {"new": 0.95, "old": 0.94}, "recall_at_own_threshold": {"new": 0.79, "old": 0.78, "difference": 0.01}},
    }


def _verdicts(summary) -> dict[int, str]:
    return {line["number"]: line["verdict"] for line in card.targets(summary)}


def test_every_target_of_the_brief_has_a_line_and_a_good_release_passes_them():
    verdicts = _verdicts(_summary())
    assert list(verdicts) == list(range(1, 12))
    assert verdicts.pop(7) == "NOT VERIFIED"  # the build and the suite answer that one, not this table
    assert set(verdicts.values()) == {"PASS"}


@pytest.mark.parametrize(
    ("number", "path", "value"),
    [
        (3, ("calibration", "method"), "isotonic"),
        (5, ("holdout_v14", "legitimate_at_high", "new"), 0.0187),
        (5, ("holdout_v14", "recall_at_those", "new"), 0.7033),
        (6, ("targeted", "new", "legit_signin", "high"), 23),
        (6, ("targeted", "new", "lookalike_tricks", "high"), 116),
        (6, ("targeted", "new", "hosted_phishing", "high"), 77),
        (6, ("targeted", "new", "lookalike_unlisted", "high"), 94),
        (6, ("targeted", "new", "tenant_names", "not_low"), 37),
        (6, ("targeted", "blogspot", "bare_plain", "low"), 1),
        (8, ("december", "legitimate_at_high", "new"), 0.0201),
        (9, ("december", "recall_at_those", "difference"), 0.0099),
        (10, ("december", "pr_auc", "new"), 0.94),
        (11, ("december", "recall_at_own_threshold", "difference"), -0.0201),
    ],
)
def test_each_limit_is_the_one_that_was_written_down(number, path, value):
    summary = copy.deepcopy(_summary())
    part = summary
    for key in path[:-1]:
        part = part[key]
    part[path[-1]] = value
    verdicts = _verdicts(summary)
    assert verdicts[number] == "FAIL"
    assert all(verdict != "FAIL" for other, verdict in verdicts.items() if other != number)
