"""The scorecard of release 1.3 as a record.

Until v1.4 this file held the limits that the saved model had to keep; they moved, unchanged, to
``test_regression_v14.py`` when model 1.4 became the saved model. What stays here is what belongs to
release 1.3 alone: its scorecard with the verdict of every target and its intervals, as they were
archived (``reports/archive/v1.3/``). Model 1.3 itself can still be run from the archive
(``scripts/rollback_check.py``).
"""

from __future__ import annotations

import json

import pytest

from phishguard import config, scorecard_v13

V10 = json.loads(config.BASELINE_V10_PATH.read_text(encoding="utf-8"))
V12 = json.loads(config.BASELINE_V12_PATH.read_text(encoding="utf-8"))
ARCHIVE = config.REPORTS_DIR / "archive" / "v1.3"

needs_archive = pytest.mark.skipif(not (ARCHIVE / f"{scorecard_v13.SCORECARD_STEM}.json").is_file() or not (config.MODELS_DIR / "archive" / "metadata_1.3.json").is_file(),
                                   reason="this copy has no archive of release 1.3")


def _read(path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


# --------------------------------------------------------------------------------------------------
# the archived scorecard
# --------------------------------------------------------------------------------------------------


@needs_archive
def test_the_archived_scorecard_is_that_of_model_13_and_keeps_every_verdict():
    card, metadata = _read(ARCHIVE / f"{scorecard_v13.SCORECARD_STEM}.json"), _read(config.MODELS_DIR / "archive" / "metadata_1.3.json")
    assert card["model_version"] == "1.3" and card["model_sha256"] == metadata["model_sha256"]
    # the table follows from the numbers in the same file, and the numbers from the model
    assert card["targets"] == scorecard_v13.targets(scorecard_v13.summary(card), V12, V10)
    # Eleven of the sixteen measured targets of the brief are met; five are recorded as FAIL
    # (docs/EVALUATION.md, section 18). A release that changes one of these lines changes it here.
    assert [line["verdict"] for line in card["targets"]] == [
        "FAIL",  # 1 new hold-out: legitimate URLs at High, 2.15% (limit 2.0%: the long-tail limit of 1.5% plus half a point)
        "FAIL",  # 2 new hold-out: crawled home pages at High, 2.52% (limit 2.0%)
        "FAIL",  # 3 new hold-out: PR-AUC 0.9482, 0.0004 below v1.2 (wanted 0.0001 above)
        "PASS",  # 4 new hold-out: recall 0.11 points above v1.2 at equal false alarms (wanted 0.02)
        "PASS",  # 5 new hold-out: hosts with a subdomain at High 14.29%, 4.35 points below v1.2 (wanted 2.01)
        "PASS",  # 6 validation false-positive rate 0.55%
        "FAIL",  # 7 validation recall 71.50% (limit 74.35%): the long-tail limit sets the threshold, D-069 and D-094
        "PASS",  # 8 sign-in set 2.05% and 4.77%
        "PASS",  # 9 look-alikes 118 of 118
        "PASS",  # 10 hosted phishing 78 of 78
        "PASS",  # 11 legitimate internationalised names at High 6.41%
        "PASS",  # 12 Blogspot: 30 of 30 with a page or tell-tale name; no bare name without meaning at Low
        "PASS",  # 13 tenant set: 40 of 40; 38 of 40 bare names not Low
        "FAIL",  # 14 unlisted look-alikes 74.22% (wanted 90%): no rule for typing errors, D-087
        "PASS",  # 15 hosting list 127 of 133
        "PASS",  # 16 the table of the long-tail limit and the choice by the rule
    ]
    # one recipe has seen the new hold-out, and it is the one this scorecard was written for
    assert len(card["holdout_uses"]) == 1 and card["holdout_uses"][0]["recipe_sha256"] == card["recipe_sha256"]
    assert card["long_tail_limit"] == 0.015 and card["long_tail_options"] == {"chosen": 0.015, "options": 6}
    versus = card["holdout"]["against_v12"]
    for kind in ("false_alarms", "misses"):  # every error of either release is in exactly one column
        entry = versus[kind]
        assert entry["repaired"] + entry["kept"] == entry["before"] and entry["kept"] + entry["new"] == entry["now"]
    assert versus["false_alarms"]["now"] == card["holdout"]["operating"]["fp"]
    assert versus["misses"]["now"] == card["holdout"]["operating"]["fn"]
    assert (versus["false_alarms"]["before"], versus["misses"]["before"]) == (V12["holdout"]["confusion"]["fp"], V12["holdout"]["confusion"]["fn"])


@needs_archive
def test_the_intervals_next_to_targets_three_to_five_belong_to_model_13_and_say_what_the_table_says():
    report, card = _read(ARCHIVE / scorecard_v13.INTERVALS_FILENAME), _read(ARCHIVE / f"{scorecard_v13.SCORECARD_STEM}.json")
    assert report["model_sha256"] == card["model_sha256"] and report["baseline_model_sha256"] == V12["model_sha256"]
    assert (report["rows"], report["resamples"], report["seed"]) == (12_000, 2_000, 20261203)
    differences = report["differences"]
    now, before = card["holdout"], V12["holdout"]
    assert differences["pr_auc"]["difference"] == pytest.approx(now["ranking"]["pr_auc"] - before["pr_auc"], abs=1e-12)
    for entry in differences.values():
        assert entry["low"] <= entry["difference"] <= entry["high"]
    # what the release may say: the reduction on hosts with a subdomain is beyond chance, the other two are not
    assert differences["flagged_share_of_hosts_with_a_subdomain"]["low"] > 0
    assert differences["pr_auc"]["low"] < 0 < differences["pr_auc"]["high"]
    assert differences["recall_at_equal_false_alarms"]["low"] < 0 < differences["recall_at_equal_false_alarms"]["high"]
