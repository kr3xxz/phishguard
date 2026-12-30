"""The release code of v1.2: recipe, hold-out record, comparison with the frozen verdicts of v1.1, report."""

from __future__ import annotations

import json

import numpy as np
import pytest

from phishguard import config, model, reporting, scorecard, scorecard_v12
from test_scorecard_v12 import V10, _card

# --------------------------------------------------------------------------------------------------
# what became of the errors of v1.1
# --------------------------------------------------------------------------------------------------


def test_every_error_of_either_release_is_counted_once():
    #                  legitimate                          phishing
    labels = np.array([0, 0, 0, 0, 0,                      1, 1, 1, 1, 1, 1])
    old = np.array(["High", "High", "Low", "Medium", "Low", "High", "High", "Low", "Medium", "Low", "High"])
    new = np.array([False, True, True, False, False,        True, False, True, True, False, True])
    result = scorecard_v12.against_baseline(labels, new, old)
    # false alarms: v1.1 flagged rows 0 and 1; v1.2 flags rows 1 and 2
    assert result["false_alarms"] == {"v1.1": 2, "v1.2": 2, "repaired": 1, "kept": 1, "new": 1}
    # misses: v1.1 missed rows 7, 8 and 9 (Medium is not caught); v1.2 misses rows 6 and 9
    assert result["misses"] == {"v1.1": 3, "v1.2": 2, "repaired": 2, "kept": 1, "new": 1}


def test_the_frozen_verdicts_are_refused_when_they_do_not_fit_the_set():
    with pytest.raises(ValueError, match="12 rows"):
        scorecard_v12.against_baseline(np.zeros(12), np.zeros(12, dtype=bool), np.array(["Low"] * 11))


# --------------------------------------------------------------------------------------------------
# the recipe: what the saved model was built from
# --------------------------------------------------------------------------------------------------


def _frames(tiny_frame) -> dict:
    return {"train": tiny_frame, "validation": tiny_frame.iloc[:120].reset_index(drop=True),
            "long_tail": tiny_frame.iloc[200:300].reset_index(drop=True)}


def test_the_recipe_covers_the_long_tail_validation_set(tiny_frame, tiny_model_dir):
    frames = _frames(tiny_frame)
    recipe = scorecard_v12.recipe_fingerprint(tiny_model_dir, frames=frames)
    assert len(recipe) == 64 and recipe == scorecard_v12.recipe_fingerprint(tiny_model_dir, frames=frames)
    relabelled = frames["long_tail"].copy()
    relabelled.loc[0, "label"] = 1 - relabelled.loc[0, "label"]  # a threshold limit is read from these labels
    assert scorecard_v12.recipe_fingerprint(tiny_model_dir, frames={**frames, "long_tail": relabelled}) != recipe
    shorter = frames["long_tail"].iloc[1:].reset_index(drop=True)
    assert scorecard_v12.recipe_fingerprint(tiny_model_dir, frames={**frames, "long_tail": shorter}) != recipe
    other_training = frames["train"].iloc[1:].reset_index(drop=True)
    assert scorecard_v12.recipe_fingerprint(tiny_model_dir, frames={**frames, "train": other_training}) != recipe


def test_the_recipe_changes_with_a_long_tail_limit(tiny_frame, tiny_model_dir, monkeypatch):
    frames = _frames(tiny_frame)
    recipe = scorecard_v12.recipe_fingerprint(tiny_model_dir, frames=frames)
    real_load = model.load_model

    def other_limit(model_dir=None):
        trained, metadata = real_load(model_dir)
        return trained, {**metadata, "long_tail_guard": {"rows": 100, "high": {"max_rate": 0.01}, "medium": {"max_rate": 0.10}}}

    monkeypatch.setattr(model, "load_model", other_limit)
    assert scorecard_v12.recipe_fingerprint(tiny_model_dir, frames=frames) != recipe


def test_the_recipe_of_v12_is_not_the_recipe_of_v11_for_the_same_tables(tiny_frame, tiny_model_dir):
    frames = _frames(tiny_frame)
    assert scorecard_v12.recipe_fingerprint(tiny_model_dir, frames=frames) != scorecard.recipe_fingerprint(tiny_model_dir, frames=frames)


# --------------------------------------------------------------------------------------------------
# the hold-out record of v1.2
# --------------------------------------------------------------------------------------------------


def test_the_new_hold_out_has_a_record_of_its_own(tmp_path):
    scorecard.record_holdout_use("a" * 64, "1.1", tmp_path, "r" * 64)  # the record of v1.1, as it stands
    assert scorecard_v12.holdout_uses(tmp_path) == []
    uses = scorecard_v12.record_holdout_use("b" * 64, "1.2", tmp_path, "s" * 64)
    assert uses == [{"model_version": "1.2", "model_sha256": "b" * 64, "recipe_sha256": "s" * 64}]
    assert json.loads((tmp_path / "v12_holdout_uses.json").read_text(encoding="utf-8")) == uses
    assert scorecard.holdout_uses(tmp_path) == [{"model_version": "1.1", "model_sha256": "a" * 64, "recipe_sha256": "r" * 64}]
    # the same recipe with other bytes is a rebuild, a second recipe is a second look
    assert len(scorecard_v12.record_holdout_use("c" * 64, "1.2", tmp_path, "s" * 64)) == 1
    assert len(scorecard_v12.record_holdout_use("d" * 64, "1.2", tmp_path, "t" * 64)) == 2


# --------------------------------------------------------------------------------------------------
# the report
# --------------------------------------------------------------------------------------------------


def _release_card(tiny_frame, tiny_model_dir, with_holdout: bool = True) -> tuple[dict, dict]:
    card, _ = _card(tiny_frame, tiny_model_dir)
    baseline = scorecard_v12.summary(card)  # "v1.1" is the same tiny model: the numbers do not matter here
    if with_holdout:
        card["holdout"]["against_v11"] = {
            "false_alarms": {"v1.1": 9, "v1.2": 5, "repaired": 6, "kept": 3, "new": 2},
            "misses": {"v1.1": 30, "v1.2": 21, "repaired": 12, "kept": 18, "new": 3},
        }
        card["holdout"]["errors"] = scorecard.score_frame(tiny_frame, model_dir=tiny_model_dir, ranks={}, errors=True)["errors"]
        card["holdout_uses"] = [{"model_version": card["model_version"], "model_sha256": card["model_sha256"], "recipe_sha256": "s" * 64}]
    else:
        del card["holdout"]
        card["holdout_uses"] = []
    card["targets"] = scorecard_v12.targets(scorecard_v12.summary(card), baseline, V10)
    card["recipe_sha256"] = "s" * 64
    return card, baseline


def test_the_report_states_every_target_with_both_releases_and_its_verdict(tiny_frame, tiny_model_dir):
    card, baseline = _release_card(tiny_frame, tiny_model_dir)
    text = reporting.render_scorecard_v12_markdown(card, baseline)
    assert text.startswith("# PhishGuard v1.2 scorecard")
    assert "| Target | v1.1 | v1.2 | Verdict |" in text
    for line in card["targets"]:
        assert f"| {line['target']} | {line['v1.1']} | {line['v1.2']} | {line['verdict']} |" in text
    assert card["model_sha256"] in text


def test_the_report_names_the_role_of_every_labelled_set(tiny_frame, tiny_model_dir):
    card, baseline = _release_card(tiny_frame, tiny_model_dir)
    text = reporting.render_scorecard_v12_markdown(card, baseline)
    assert "Long-tail validation set" in text and "its legitimate URLs set both thresholds" in text
    assert "third look" in text  # the v1.0 test split
    assert "scored once" in text  # the new hold-out
    assert "Fresh hold-out of v1.2" in text


def test_the_report_says_what_became_of_the_errors_of_v11(tiny_frame, tiny_model_dir):
    card, baseline = _release_card(tiny_frame, tiny_model_dir)
    text = reporting.render_scorecard_v12_markdown(card, baseline)
    assert "| False alarms (legitimate URLs at High) | 9 | 5 | 6 | 3 | 2 |" in text
    assert "| Misses (phishing URLs below High) | 30 | 21 | 12 | 18 | 3 |" in text
    assert "most confidently wrong" in text  # the error analysis of the hold-out


def test_the_report_compares_the_releases_at_equal_numbers_of_false_alarms(tiny_frame, tiny_model_dir):
    card, baseline = _release_card(tiny_frame, tiny_model_dir)
    text = reporting.render_scorecard_v12_markdown(card, baseline)
    assert "## Fresh hold-out of v1.2: recall at an equal number of false alarms" in text
    curve = card["holdout"]["tradeoff"]
    allowed = int(0.02 * curve["legitimate"])
    assert f"| {allowed} (2.0%) | {curve['true_positives'][allowed] / curve['phishing']:.2%} |" in text
    # the curve is the most a release can catch with that many false alarms: the reader is told why
    # its last line can differ a little from the recall at the threshold
    assert "can be a few more than its threshold catches" in text


def test_the_report_says_that_one_model_has_seen_the_hold_out_or_warns(tiny_frame, tiny_model_dir):
    card, baseline = _release_card(tiny_frame, tiny_model_dir)
    assert "scored by one v1.2 model, this one" in reporting.render_scorecard_v12_markdown(card, baseline)
    card["holdout_uses"].append({"model_version": "1.2", "model_sha256": "e" * 64, "recipe_sha256": "t" * 64})
    assert "WARNING" in reporting.render_scorecard_v12_markdown(card, baseline)


def test_the_report_without_the_hold_out_says_so(tiny_frame, tiny_model_dir):
    card, baseline = _release_card(tiny_frame, tiny_model_dir, with_holdout=False)
    text = reporting.render_scorecard_v12_markdown(card, baseline)
    assert "The fresh hold-out of v1.2 has not been scored in this run" in text
    assert text.count("NOT VERIFIED") == 4 and "most confidently wrong" not in text


# --------------------------------------------------------------------------------------------------
# the release run
# --------------------------------------------------------------------------------------------------


def test_the_release_run_writes_the_scorecard_the_report_and_the_record(tiny_frame, tiny_model_dir, tmp_path, monkeypatch):
    card, _ = _card(tiny_frame, tiny_model_dir)
    card["holdout"]["errors"] = scorecard.score_frame(tiny_frame, model_dir=tiny_model_dir, ranks={}, errors=True)["errors"]
    asked = {}

    def collect(model_dir=None, **options):
        asked.update(options)
        return card

    monkeypatch.setattr(scorecard_v12, "collect", collect)
    monkeypatch.setattr(scorecard_v12, "recipe_fingerprint", lambda model_dir=None: "s" * 64)
    logged: list[str] = []
    result = scorecard_v12.run_release(tiny_model_dir, tmp_path, log=logged.append)
    assert asked == {"with_holdout": True, "with_test": True, "holdout_errors": True}
    assert len(result["targets"]) == 11 and result["recipe_sha256"] == "s" * 64
    saved = json.loads((tmp_path / "v12_scorecard.json").read_text(encoding="utf-8"))
    assert saved["targets"] == result["targets"] and saved["model_sha256"] == card["model_sha256"]
    assert (tmp_path / "v12_scorecard.md").read_text(encoding="utf-8").startswith("# PhishGuard v1.2 scorecard")
    assert json.loads((tmp_path / "v12_holdout_uses.json").read_text(encoding="utf-8")) == [
        {"model_version": card["model_version"], "model_sha256": card["model_sha256"], "recipe_sha256": "s" * 64}
    ]
    assert not (tmp_path / "v11_holdout_uses.json").exists()  # the record of v1.1 is not this run's to write
    assert sum("PASS" in line or "FAIL" in line for line in logged) == 11


def test_the_frozen_verdicts_of_v11_are_read_with_their_hash_checked(tmp_path, monkeypatch):
    levels = scorecard_v12.baseline_levels()
    assert len(levels) == config.HOLDOUT_V12_ROWS and set(levels) == {"High", "Medium", "Low"}
    changed = tmp_path / "scores.csv"
    changed.write_text(config.BASELINE_V11_SCORES_PATH.read_text(encoding="utf-8").replace("High", "Low", 1), encoding="utf-8")
    monkeypatch.setattr(config, "BASELINE_V11_SCORES_PATH", changed)
    with pytest.raises(ValueError, match="frozen"):
        scorecard_v12.baseline_levels()
