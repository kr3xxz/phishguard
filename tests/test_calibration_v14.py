"""Tests for the v1.4 Phase B analysis helpers."""

from __future__ import annotations

import pytest

from phishguard import calibration_v14


def test_wilson_interval_contains_the_observed_rate():
    low, high = calibration_v14.wilson_interval(10, 100)
    assert 0.10 >= low and 0.10 <= high
    assert low == pytest.approx(0.0552, abs=0.002)
    assert high == pytest.approx(0.1744, abs=0.002)


def test_wilson_interval_rejects_invalid_counts():
    with pytest.raises(ValueError):
        calibration_v14.wilson_interval(1, 0)
    with pytest.raises(ValueError):
        calibration_v14.wilson_interval(11, 10)


def test_calibration_rule_requires_the_full_margin_and_no_pr_auc_decline():
    table = {
        "sigmoid": {"log_loss": 0.20, "pr_auc": 0.90},
        "isotonic": {"log_loss": 0.1989, "pr_auc": 0.90},
    }
    assert calibration_v14.calibration_decision(table)["decision"] == "isotonic"
    table["isotonic"]["pr_auc"] = 0.8999
    assert calibration_v14.calibration_decision(table)["decision"] == "sigmoid"
    table["isotonic"] = {"log_loss": 0.1995, "pr_auc": 0.91}
    assert calibration_v14.calibration_decision(table)["decision"] == "sigmoid"


def test_phase_b_report_states_the_same_month_limitation():
    from phishguard import holdout_v14

    assert "not a later-month crawl" in holdout_v14.HOLDOUT_V14_SOURCE_LIMITATION
