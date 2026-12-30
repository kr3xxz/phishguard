"""The v1.2 scorecard: the trade-off curve of a model and the target table of the v1.2 brief.

The limits tested here were written into ``docs/BRIEF_V1_2.md`` before model 1.1 was scored on the
new hold-out and before any v1.2 model existed. A test in this file fails when a limit is edited.
"""

from __future__ import annotations

import numpy as np
import pytest

from phishguard import scorecard_v12

# --------------------------------------------------------------------------------------------------
# the trade-off curve: recall at every number of false alarms
# --------------------------------------------------------------------------------------------------

LABELS = np.array([0, 0, 0, 1, 1, 1, 1])
SCORES = np.array([0.9, 0.5, 0.2, 0.95, 0.7, 0.6, 0.1])


def test_the_curve_counts_the_phishing_urls_caught_at_each_number_of_false_alarms():
    curve = scorecard_v12.tradeoff_curve(LABELS, SCORES, max_false_positives=3)
    assert (curve["legitimate"], curve["phishing"]) == (3, 4)
    # no false alarm: only 0.95 is above every legitimate score; one allowed: 0.7 and 0.6 come in;
    # a second does not help (the next phishing score, 0.1, lies below every legitimate one)
    assert curve["true_positives"] == [1, 3, 3, 4]


def test_a_tie_between_the_classes_counts_as_a_false_alarm_before_it_counts_as_a_catch():
    curve = scorecard_v12.tradeoff_curve(np.array([0, 1, 1]), np.array([0.8, 0.8, 0.9]), max_false_positives=1)
    assert curve["true_positives"] == [1, 2]  # "score >= threshold": 0.8 cannot be caught without flagging its twin


def test_the_curve_stops_at_the_requested_number_of_false_alarms():
    curve = scorecard_v12.tradeoff_curve(LABELS, SCORES, max_false_positives=1)
    assert curve["true_positives"] == [1, 3]


def test_recall_is_read_off_the_curve_and_is_unknown_beyond_its_end():
    curve = scorecard_v12.tradeoff_curve(LABELS, SCORES, max_false_positives=2)
    assert scorecard_v12.recall_at_false_positives(curve, 0) == pytest.approx(0.25)
    assert scorecard_v12.recall_at_false_positives(curve, 2) == pytest.approx(0.75)
    assert scorecard_v12.recall_at_false_positives(curve, 3) is None


# --------------------------------------------------------------------------------------------------
# the target table of the v1.2 brief
# --------------------------------------------------------------------------------------------------

# What the standing limits refer to: the frozen v1.0 baseline (validation recall, look-alikes caught).
V10 = {"validation": {"recall": 0.7635}, "targeted": {"lookalike_tricks": {"high": 117}}}
N_LEGITIMATE, N_PHISHING = 7_568, 4_432


def _part(rows: int, high: int, medium: int = 0) -> dict:
    return {"rows": rows, "high": high, "medium": medium, "low": rows - high - medium, "errors": 0,
            "share_high": high / rows, "share_medium_or_high": (high + medium) / rows}


def _summary(
    *, signin=(15, 12), lookalikes=118, hosted=78, idn=5, blogspot=40, recall=0.757, fpr=0.0099, pr_auc=0.9465,
    holdout_pr_auc=0.95, holdout_recall=0.74, holdout_false_alarms=150, home_pages_flagged=120, curve=None,
) -> dict:
    result = {
        "targeted": {
            "legit_signin": _part(440, *signin), "lookalike_tricks": _part(118, lookalikes), "hosted_phishing": _part(78, hosted),
            "legit_idn": _part(200, idn), "blogspot_country": _part(40, blogspot),
        },
        "validation": {"pr_auc": pr_auc, "recall": recall, "fpr": fpr},
    }
    if holdout_pr_auc is not None:
        result["holdout"] = {
            "pr_auc": holdout_pr_auc,
            "recall": holdout_recall,
            "fpr": holdout_false_alarms / N_LEGITIMATE,
            "confusion": {"fp": holdout_false_alarms, "tp": round(holdout_recall * N_PHISHING)},
            "home_pages": {"rows": 6_111, "flagged": home_pages_flagged, "rate": home_pages_flagged / 6_111},
        }
        if curve is not None:
            result["holdout"]["tradeoff"] = curve
    return result


def _flat_curve(recall: float, length: int = 400) -> dict:
    """A model that catches the same share of phishing at every number of false alarms."""
    return {"legitimate": N_LEGITIMATE, "phishing": N_PHISHING, "true_positives": [round(recall * N_PHISHING)] * length}


# v1.1 as the brief expects it: about 4% false alarms on the new hold-out, and 66% recall once its
# threshold is moved to the false-alarm rate of v1.2.
V11 = _summary(signin=(15, 12), idn=180, blogspot=14, recall=0.757, fpr=0.0100, pr_auc=0.9465, holdout_pr_auc=0.92,
               holdout_recall=0.75, holdout_false_alarms=316, home_pages_flagged=266, curve=_flat_curve(0.66))


def _verdicts(now: dict) -> list[str]:
    return [line["verdict"] for line in scorecard_v12.targets(now, V11, V10)]


def test_the_table_has_one_line_per_measurable_target_with_both_releases():
    lines = scorecard_v12.targets(_summary(), V11, V10)
    assert len(lines) == 11 and all(set(line) == {"target", "v1.1", "v1.2", "verdict"} for line in lines)
    assert [line["verdict"] for line in lines] == ["PASS"] * 11
    assert "1.98%" in lines[0]["v1.2"] and "4.18%" in lines[0]["v1.1"]  # 150 and 316 of 7,568
    assert "66.00%" in lines[3]["v1.1"] and "150" in lines[3]["v1.1"]  # v1.1 at the false alarms of v1.2


@pytest.mark.parametrize(
    ("changes", "failing"),
    [
        ({"holdout_false_alarms": 190}, 0),  # 2.51% of 7,568: just over 2.5%
        ({"home_pages_flagged": 153}, 1),  # 2.504% of 6,111
        ({"holdout_pr_auc": 0.9264}, 2),  # more than 0.02 below validation (0.9465)
        ({"holdout_pr_auc": 0.9349, "pr_auc": 0.9400}, 2),  # near validation, but less than 0.015 above v1.1 (0.92)
        ({"holdout_recall": 0.7099}, 3),  # less than 5 points above v1.1's 66% at an equal false-alarm rate
        ({"fpr": 0.0101}, 4),
        ({"recall": 0.7434}, 5),  # more than 2 points below v1.0 (76.35%)
        ({"idn": 21}, 6),  # 10.5% of 200
        ({"lookalikes": 116}, 7),  # above 95% of 118, but below the standing 117
        ({"hosted": 77}, 8),
        ({"blogspot": 37}, 9),  # 92.5% of 40
        ({"signin": (23, 0)}, 10),  # 5.2% at High
        ({"signin": (15, 30)}, 10),  # 10.2% at Medium or High
    ],
)
def test_each_target_fails_on_its_own_number_and_only_then(changes, failing):
    expected = ["PASS"] * 11
    expected[failing] = "FAIL"
    assert _verdicts(_summary(**changes)) == expected


@pytest.mark.parametrize(
    "changes",
    [
        {"holdout_false_alarms": 189},  # 2.497%
        {"holdout_pr_auc": 0.9350},  # exactly 0.015 above v1.1 and well inside 0.02 of validation
        {"holdout_pr_auc": 0.9350, "pr_auc": 0.9550},  # ... and exactly 0.02 below validation
        # A hold-out far ABOVE validation is no failure: the limit guards against a hold-out that is
        # worse than validation (reading fixed in decision D-072, before any v1.2 model existed).
        {"holdout_pr_auc": 0.9900},
        {"holdout_recall": 0.7101},  # just over 5 points above 66%
        {"recall": 0.7435},  # exactly two points below v1.0
        {"idn": 20},  # exactly 10%
        {"lookalikes": 117},
        {"blogspot": 38},  # exactly 95%
        {"signin": (22, 22)},  # exactly 5% and 10%
    ],
)
def test_a_number_on_its_limit_is_inside_it(changes):
    assert _verdicts(_summary(**changes)) == ["PASS"] * 11


def test_the_hold_out_targets_are_not_verified_until_the_hold_out_has_been_scored():
    lines = scorecard_v12.targets(_summary(holdout_pr_auc=None), V11, V10)
    assert [line["verdict"] for line in lines] == ["NOT VERIFIED"] * 4 + ["PASS"] * 7
    assert all(line["v1.2"] == "not scored" for line in lines[:4])


# --------------------------------------------------------------------------------------------------
# the summary that is frozen as the v1.1 baseline and compared later
# --------------------------------------------------------------------------------------------------


def _card(tiny_frame, tiny_model_dir) -> tuple[dict, dict]:
    """A scorecard made of the tiny data, with the sources of a hold-out, and what the test knows about it."""
    from phishguard import config, model, scorecard

    frame = tiny_frame.copy()
    deep = (frame["path_length"] > 0) | (frame["query_length"] > 0)
    frame["source"] = np.where(frame["label"] == 1, "phishing_database", np.where(deep, "gdelt_2026", "commoncrawl"))
    trained, _ = model.load_model(tiny_model_dir)
    probabilities = trained.probabilities(frame)
    labelled = scorecard.score_frame(frame, model_dir=tiny_model_dir, ranks={})
    home = ((frame["label"] == 0) & ~deep).to_numpy()
    n_legitimate = int((frame["label"] == 0).sum())
    card = {
        "targeted": {name: {"rows": 4, "high": 1, "medium": 1, "low": 2, "errors": 0, "share_high": 0.25,
                            "share_medium_or_high": 0.5, "items": []} for name in (*config.TARGETED_SETS, *config.TARGETED_SETS_V12)},
        "challenge": {"rows": 76, "correct": 70, "misses": []},
        "validation": labelled, "long_tail_validation": labelled, "test": labelled,
        "holdout": {**labelled, "tradeoff": scorecard_v12.tradeoff_curve(frame["label"].to_numpy(), probabilities, max_false_positives=n_legitimate)},
        "model_version": labelled["model_version"], "model_sha256": labelled["model_sha256"],
    }
    known = {"home_rows": int(home.sum()), "home_flagged": int((probabilities[home] >= trained.threshold).sum())}
    return card, known


def test_the_summary_keeps_what_the_targets_need_and_drops_the_bulk(tiny_frame, tiny_model_dir):
    card, known = _card(tiny_frame, tiny_model_dir)
    frozen = scorecard_v12.summary(card)
    assert set(frozen["targeted"]) == {"legit_signin", "lookalike_tricks", "hosted_phishing", "legit_idn", "blogspot_country"}
    assert "items" not in frozen["targeted"]["legit_idn"] and frozen["targeted"]["legit_idn"]["high"] == 1
    for name in ("validation", "long_tail_validation", "test", "holdout"):
        assert frozen[name]["rows"] == len(tiny_frame) and 0.0 <= frozen[name]["pr_auc"] <= 1.0
        assert frozen[name]["confusion"]["fp"] == card[name]["operating"]["fp"]
        assert "legitimate_bare" in frozen[name]["slices"]
    assert frozen["holdout"]["home_pages"] == {
        "rows": known["home_rows"], "flagged": known["home_flagged"], "rate": known["home_flagged"] / known["home_rows"],
    }
    assert frozen["holdout"]["tradeoff"] == card["holdout"]["tradeoff"]
    assert "tradeoff" not in frozen["validation"] and "home_pages" not in frozen["validation"]


def test_a_summary_of_a_card_without_the_hold_out_has_no_hold_out_entry(tiny_frame, tiny_model_dir):
    card, _ = _card(tiny_frame, tiny_model_dir)
    del card["holdout"]
    frozen = scorecard_v12.summary(card)
    assert "holdout" not in frozen and frozen["long_tail_validation"]["rows"] == len(tiny_frame)


def test_a_summary_goes_through_the_target_table(tiny_frame, tiny_model_dir):
    card, _ = _card(tiny_frame, tiny_model_dir)
    frozen = scorecard_v12.summary(card)
    lines = scorecard_v12.targets(frozen, frozen, V10)
    assert len(lines) == 11 and {line["verdict"] for line in lines} <= {"PASS", "FAIL"}
    assert lines[3]["verdict"] == "FAIL"  # a model is never 5 points better than itself at an equal false-alarm rate


def test_the_frozen_v11_baseline_is_the_released_model_on_the_frozen_sets_and_has_not_been_edited():
    import json

    from phishguard import config
    from phishguard.integrity import sha256_file

    assert config.BASELINE_V11_SHA256, "the v1.1 baseline must be frozen before any model change (v1.2, Phase A)"
    assert sha256_file(config.BASELINE_V11_PATH) == config.BASELINE_V11_SHA256
    text = config.BASELINE_V11_PATH.read_text(encoding="utf-8")
    baseline = json.loads(text)
    assert baseline["model_version"] == "1.1"
    assert baseline["model_sha256"] == "ca4d954781b9a459bdd5f96264ad6fac00d3044712135ddea91e65916a6b8dcb"  # the release of v1.1
    pinned = {**config.TARGETED_SHA256, **config.TARGETED_V12_SHA256, "holdout": config.HOLDOUT_V12_SHA256,
              "long_tail_validation": config.HOLDOUT_SHA256}
    for name, digest in pinned.items():
        assert baseline["sets_sha256"][name] == digest, name
    assert "http" not in text and "hxxp" not in text  # totals, slices and a curve: never a URL of the new hold-out
    curve = baseline["holdout"]["tradeoff"]
    assert (curve["legitimate"], curve["phishing"]) == (7_568, 4_432)
    caught = curve["true_positives"]
    assert len(caught) == int(scorecard_v12.CURVE_MAX_FPR * 7_568) + 1 and caught == sorted(caught) and caught[-1] <= 4_432
    # the curve is the best the model can do at each number of false alarms, so it cannot lie below its operating point
    operating = baseline["holdout"]["confusion"]
    assert caught[operating["fp"]] >= operating["tp"] > caught[0]


def test_a_false_alarm_count_beyond_the_frozen_curve_cannot_pass_the_recall_target():
    # v1.2 flags more legitimate URLs than the frozen curve of v1.1 covers: nothing to compare with
    short = {**V11, "holdout": {**V11["holdout"], "tradeoff": _flat_curve(0.66, length=100)}}
    lines = scorecard_v12.targets(_summary(holdout_false_alarms=150), short, V10)
    assert lines[3]["verdict"] == "FAIL" and "beyond" in lines[3]["v1.1"]
