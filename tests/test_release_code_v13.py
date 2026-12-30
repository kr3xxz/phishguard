"""The release code of v1.3: recipe, hold-out record, the table behind the long-tail limit, report, run."""

from __future__ import annotations

import json

import numpy as np
import pytest

from phishguard import cli, config, model, reporting, scorecard, scorecard_v12, scorecard_v13
from test_scorecard_v13 import V10, _card

# --------------------------------------------------------------------------------------------------
# the recipe: what the saved model was built from
# --------------------------------------------------------------------------------------------------


def _frames(tiny_frame) -> dict:
    return {"train": tiny_frame, "validation": tiny_frame.iloc[:120].reset_index(drop=True),
            "long_tail": tiny_frame.iloc[200:300].reset_index(drop=True)}


def test_the_recipe_covers_the_training_data_the_validation_split_and_both_long_tail_sets(tiny_frame, tiny_model_dir):
    frames = _frames(tiny_frame)
    recipe = scorecard_v13.recipe_fingerprint(tiny_model_dir, frames=frames)
    assert len(recipe) == 64 and recipe == scorecard_v13.recipe_fingerprint(tiny_model_dir, frames=frames)
    relabelled = frames["long_tail"].copy()
    relabelled.loc[0, "label"] = 1 - relabelled.loc[0, "label"]  # a threshold limit is read from these labels
    assert scorecard_v13.recipe_fingerprint(tiny_model_dir, frames={**frames, "long_tail": relabelled}) != recipe
    other_training = frames["train"].iloc[1:].reset_index(drop=True)
    assert scorecard_v13.recipe_fingerprint(tiny_model_dir, frames={**frames, "train": other_training}) != recipe
    renamed = frames["train"].copy()
    renamed.loc[0, "url_norm"] = "*.changed.example"  # the text that the n-grams read is part of the recipe
    assert scorecard_v13.recipe_fingerprint(tiny_model_dir, frames={**frames, "train": renamed}) != recipe


def test_the_recipe_of_v13_is_not_the_recipe_of_v12_for_the_same_tables_and_changes_with_the_limit(tiny_frame, tiny_model_dir, monkeypatch):
    frames = _frames(tiny_frame)
    recipe = scorecard_v13.recipe_fingerprint(tiny_model_dir, frames=frames)
    assert recipe != scorecard_v12.recipe_fingerprint(tiny_model_dir, frames=frames)
    real_load = model.load_model

    def other_limit(model_dir=None):
        trained, metadata = real_load(model_dir)
        return trained, {**metadata, "long_tail_guard": {"rows": 100, "high": {"max_rate": 0.025}, "medium": {"max_rate": 0.10}}}

    monkeypatch.setattr(model, "load_model", other_limit)
    assert scorecard_v13.recipe_fingerprint(tiny_model_dir, frames=frames) != recipe


def test_the_new_hold_out_has_a_record_of_its_own(tmp_path):
    scorecard_v12.record_holdout_use("a" * 64, "1.2", tmp_path, "r" * 64)  # the record of v1.2, as it stands
    assert scorecard_v13.holdout_uses(tmp_path) == []
    uses = scorecard_v13.record_holdout_use("b" * 64, "1.3", tmp_path, "s" * 64)
    assert uses == [{"model_version": "1.3", "model_sha256": "b" * 64, "recipe_sha256": "s" * 64}]
    assert json.loads((tmp_path / "v13_holdout_uses.json").read_text(encoding="utf-8")) == uses
    assert scorecard_v12.holdout_uses(tmp_path) == [{"model_version": "1.2", "model_sha256": "a" * 64, "recipe_sha256": "r" * 64}]
    assert len(scorecard_v13.record_holdout_use("c" * 64, "1.3", tmp_path, "s" * 64)) == 1  # a rebuild of the same recipe
    assert len(scorecard_v13.record_holdout_use("d" * 64, "1.3", tmp_path, "t" * 64)) == 2  # a second look


# --------------------------------------------------------------------------------------------------
# the long-tail limit (item 5): the price of a false alarm, and the rule of the brief
# --------------------------------------------------------------------------------------------------

LABELS = np.array([0, 0, 0, 0, 1, 1, 1, 1, 1, 1])
SCORES = np.array([0.90, 0.60, 0.30, 0.10, 0.95, 0.80, 0.70, 0.50, 0.40, 0.20])


def test_the_price_of_a_false_alarm_is_the_phishing_gained_per_false_alarm_between_two_thresholds():
    # from 0.85 down to 0.45: the legitimate URL at 0.60 becomes a false alarm, and 0.80, 0.70 and 0.50 are caught
    assert scorecard_v13.price_per_false_alarm(LABELS, SCORES, 0.85, 0.45) == pytest.approx(3.0)
    assert scorecard_v13.price_per_false_alarm(LABELS, SCORES, 0.45, 0.85) == pytest.approx(3.0)  # the order does not matter
    # from 0.45 down to 0.15: one more false alarm (0.30), two more catches (0.40, 0.20)
    assert scorecard_v13.price_per_false_alarm(LABELS, SCORES, 0.45, 0.15) == pytest.approx(2.0)
    assert scorecard_v13.price_per_false_alarm(LABELS, SCORES, 0.85, 0.75) is None  # no false alarm lies between


PRICES = {0.010: 6.0, 0.015: 4.5, 0.020: 3.3, 0.025: 2.4, 0.030: 1.9}


def test_the_limit_stays_when_the_two_prices_are_within_a_factor_of_one_and_a_half():
    for validation_price in (3.0, 2.3, 4.9):  # 3.3 against these: factors 1.10, 1.43 and 1.48
        choice = scorecard_v13.choose_limit(0.02, validation_price, PRICES)
        assert choice["chosen"] == 0.02 and choice["moved"] is False
    assert scorecard_v13.LIMIT_PRICE_FACTOR == 1.5 and scorecard_v13.LIMIT_STEP == 0.005


def test_the_limit_moves_one_step_towards_the_option_whose_price_is_closest():
    cheaper = scorecard_v13.choose_limit(0.02, 2.0, PRICES)  # 3.3 / 2.0 = 1.65; the price of 2.0 is nearest at 3.0%
    assert cheaper["chosen"] == 0.025 and cheaper["moved"] is True and cheaper["closest"] == 0.030
    dearer = scorecard_v13.choose_limit(0.02, 6.5, PRICES)  # 6.5 / 3.3 = 1.97; nearest at 1.0%
    assert dearer["chosen"] == 0.015 and dearer["closest"] == 0.010
    assert "1.65" in cheaper["reason"] or "1.6" in cheaper["reason"]


def test_a_price_that_cannot_be_measured_leaves_the_limit_where_it_is():
    assert scorecard_v13.choose_limit(0.02, None, PRICES)["chosen"] == 0.02
    assert scorecard_v13.choose_limit(0.02, 2.0, {**PRICES, 0.020: None})["chosen"] == 0.02


def _options(tiny_frame, tiny_model_dir):
    trained, _ = model.load_model(tiny_model_dir)
    tail = tiny_frame.assign(source=np.where(tiny_frame["label"] == 1, "phishing_database", "commoncrawl"))
    return scorecard_v13.limit_options(
        trained, validation=tiny_frame, guard=None, tails={"L": tail, "H12": tail},
        targeted={"some_set": np.array([0.99, 0.60, 0.10])},
    )


def test_the_table_of_options_has_one_line_per_limit_and_one_without_a_limit(tiny_frame, tiny_model_dir):
    table = _options(tiny_frame, tiny_model_dir)
    assert [row["limit"] for row in table["options"]] == [0.01, 0.015, 0.02, 0.025, 0.03, None]
    thresholds = [row["threshold"] for row in table["options"]]
    assert thresholds == sorted(thresholds, reverse=True)  # a looser limit never raises the threshold
    for row in table["options"]:
        assert set(row) >= {"limit", "threshold", "threshold_low", "validation", "long_tail", "L", "H12", "targeted", "price"}
        assert 0.0 <= row["validation"]["recall"] <= 1.0 and row["targeted"]["some_set"]["rows"] == 3
        if row["limit"] is not None:
            assert row["long_tail"]["fpr"] <= row["limit"] + 1e-12  # both sets together keep the limit
        for name in ("L", "H12"):
            assert set(row[name]) >= {"fpr", "recall", "fp", "crawled_pages", "home_pages"}
    assert table["current"] == config.LONG_TAIL_FPR and table["choice"]["chosen"] in (0.015, 0.02, 0.025)
    assert set(table["prices"]) >= {"validation", "long_tail"}


def test_the_table_is_written_as_json_and_as_a_page_and_names_its_model(tiny_frame, tiny_model_dir, tmp_path, monkeypatch):
    monkeypatch.setattr(scorecard_v13, "_limit_inputs", lambda model_dir=None: {
        "validation": tiny_frame, "guard": None,
        "tails": {"L": tiny_frame.assign(source="commoncrawl"), "H12": tiny_frame.assign(source="commoncrawl")},
        "targeted": {"some_set": np.array([0.99, 0.60, 0.10])},
    })
    table = scorecard_v13.write_limit_options(tiny_model_dir, tmp_path, log=lambda text: None)
    saved = json.loads((tmp_path / "v13_long_tail_options.json").read_text(encoding="utf-8"))
    assert saved["model_sha256"] == table["model_sha256"] == model.load_model(tiny_model_dir)[1]["model_sha256"]
    assert saved["choice"]["chosen"] == table["choice"]["chosen"] and len(saved["options"]) == 6
    page = (tmp_path / "v13_long_tail_options.md").read_text(encoding="utf-8")
    assert page.startswith("# The long-tail limit") and "| no limit |" in page and "phishing URLs per false alarm" in page
    # the scorecard takes the table only for the model it was made for
    assert scorecard_v13.limit_options_summary(table["model_sha256"], tmp_path) == {"chosen": table["choice"]["chosen"], "options": 6}
    assert scorecard_v13.limit_options_summary("f" * 64, tmp_path) is None
    assert scorecard_v13.limit_options_summary(table["model_sha256"], tmp_path / "nowhere") is None


# --------------------------------------------------------------------------------------------------
# the report
# --------------------------------------------------------------------------------------------------


def _release_card(tiny_frame, tiny_model_dir, with_holdout: bool = True) -> tuple[dict, dict]:
    card, _ = _card(tiny_frame, tiny_model_dir)
    baseline = scorecard_v13.summary(card)  # "v1.2" is the same tiny model: the numbers do not matter here
    card["long_tail_options"] = {"chosen": 0.02, "options": 6}
    if with_holdout:
        card["holdout"]["against_v12"] = {
            "false_alarms": {"before": 9, "now": 5, "repaired": 6, "kept": 3, "new": 2},
            "misses": {"before": 30, "now": 21, "repaired": 12, "kept": 18, "new": 3},
        }
        card["holdout"]["errors"] = scorecard.score_frame(tiny_frame, model_dir=tiny_model_dir, ranks={}, errors=True)["errors"]
        card["holdout_uses"] = [{"model_version": card["model_version"], "model_sha256": card["model_sha256"], "recipe_sha256": "s" * 64}]
    else:
        del card["holdout"]
        card["holdout_uses"] = []
    card["targets"] = scorecard_v13.targets(scorecard_v13.summary(card), baseline, V10)
    card["recipe_sha256"] = "s" * 64
    return card, baseline


def test_the_report_states_every_target_with_both_releases_and_its_verdict(tiny_frame, tiny_model_dir):
    card, baseline = _release_card(tiny_frame, tiny_model_dir)
    text = reporting.render_scorecard_v13_markdown(card, baseline)
    assert text.startswith("# PhishGuard v1.3 scorecard")
    assert "| # | Target | v1.2 | v1.3 | Verdict |" in text
    for number, line in enumerate(card["targets"], start=1):
        assert f"| {number} | {line['target']} | {line['v1.2']} | {line['v1.3']} | {line['verdict']} |" in text
    assert card["model_sha256"] in text and "seventeenth target" in text


def test_the_report_names_the_role_of_every_labelled_set(tiny_frame, tiny_model_dir):
    card, baseline = _release_card(tiny_frame, tiny_model_dir)
    text = reporting.render_scorecard_v13_markdown(card, baseline)
    assert "Long-tail validation set" in text and "Second long-tail validation set" in text
    assert "fourth look" in text  # the v1.0 test split
    assert "Fresh hold-out of v1.3" in text and "scored once" in text


def test_the_report_says_what_the_hold_out_was_asked_for_and_what_became_of_the_errors_of_v12(tiny_frame, tiny_model_dir):
    card, baseline = _release_card(tiny_frame, tiny_model_dir)
    text = reporting.render_scorecard_v13_markdown(card, baseline)
    assert "## What the final model shows on H12, and the half of it that the hold-out is asked for" in text
    assert "| False alarms (legitimate URLs at High) | 9 | 5 | 6 | 3 | 2 |" in text
    assert "| Misses (phishing URLs below High) | 30 | 21 | 12 | 18 | 3 |" in text
    assert "most confidently wrong" in text  # the error analysis of the hold-out
    assert "## Fresh hold-out of v1.3: recall at an equal number of false alarms" in text


def test_the_report_shows_the_new_sets_by_kind(tiny_frame, tiny_model_dir):
    card, baseline = _release_card(tiny_frame, tiny_model_dir)
    text = reporting.render_scorecard_v13_markdown(card, baseline)
    assert "## Tenant addresses and look-alikes by kind" in text
    assert "Hosting list against the newer phishing file" in text and "15 of 20" in text  # the tiny card's coverage
    assert "Blogspot country set, bare addresses with a name without meaning" in text


def test_the_report_says_that_one_model_has_seen_the_hold_out_or_warns(tiny_frame, tiny_model_dir):
    card, baseline = _release_card(tiny_frame, tiny_model_dir)
    assert "scored by one v1.3 model, this one" in reporting.render_scorecard_v13_markdown(card, baseline)
    card["holdout_uses"].append({"model_version": "1.3", "model_sha256": "e" * 64, "recipe_sha256": "t" * 64})
    assert "WARNING" in reporting.render_scorecard_v13_markdown(card, baseline)


def test_the_report_without_the_hold_out_says_so(tiny_frame, tiny_model_dir):
    card, baseline = _release_card(tiny_frame, tiny_model_dir, with_holdout=False)
    text = reporting.render_scorecard_v13_markdown(card, baseline)
    assert "The fresh hold-out of v1.3 has not been scored in this run" in text
    assert text.count("| NOT VERIFIED |") == 5 and "most confidently wrong" not in text


# --------------------------------------------------------------------------------------------------
# the release run and the command line
# --------------------------------------------------------------------------------------------------


def test_the_release_run_writes_the_scorecard_the_report_and_the_record(tiny_frame, tiny_model_dir, tmp_path, monkeypatch):
    card, _ = _card(tiny_frame, tiny_model_dir)
    card["holdout"]["errors"] = scorecard.score_frame(tiny_frame, model_dir=tiny_model_dir, ranks={}, errors=True)["errors"]
    asked = {}

    def collect(model_dir=None, **options):
        asked.update(options)
        return card

    monkeypatch.setattr(scorecard_v13, "collect", collect)
    monkeypatch.setattr(scorecard_v13, "recipe_fingerprint", lambda model_dir=None: "s" * 64)
    (tmp_path / "v13_long_tail_options.json").write_text(json.dumps(
        {"model_sha256": card["model_sha256"], "choice": {"chosen": 0.02}, "options": [{}] * 6}), encoding="utf-8")
    logged: list[str] = []
    result = scorecard_v13.run_release(tiny_model_dir, tmp_path, log=logged.append)
    assert asked == {"with_holdout": True, "with_test": True, "holdout_errors": True}
    assert len(result["targets"]) == 16 and result["recipe_sha256"] == "s" * 64
    assert result["targets"][15]["verdict"] == "PASS"  # the table of the limit exists for this model and chose its limit
    saved = json.loads((tmp_path / "v13_scorecard.json").read_text(encoding="utf-8"))
    assert saved["targets"] == result["targets"] and saved["model_sha256"] == card["model_sha256"]
    assert (tmp_path / "v13_scorecard.md").read_text(encoding="utf-8").startswith("# PhishGuard v1.3 scorecard")
    assert json.loads((tmp_path / "v13_holdout_uses.json").read_text(encoding="utf-8")) == [
        {"model_version": card["model_version"], "model_sha256": card["model_sha256"], "recipe_sha256": "s" * 64}
    ]
    assert not (tmp_path / "v12_holdout_uses.json").exists()  # the record of v1.2 is not this run's to write
    assert sum(line.startswith("[evaluate] PASS") or line.startswith("[evaluate] FAIL") or "NOT VERIFIED" in line for line in logged) == 16


def test_the_evaluate_command_writes_the_table_of_the_limit_before_the_scorecard(monkeypatch, evaluation_steps_replaced):
    # the order is that of v1.3; both steps are those of the live release (v1.7: the fixture covers every other step)
    from phishguard import evaluate, scorecard_v17

    calls: list[str] = []
    monkeypatch.setattr(evaluate, "run_baselines", lambda: calls.append("baselines"))
    monkeypatch.setattr(evaluate, "evaluate_model", lambda split: calls.append(f"model on {split}"))
    monkeypatch.setattr(scorecard_v17, "write_limit_options", lambda: calls.append("limit"))
    monkeypatch.setattr(scorecard_v17, "run_release", lambda: calls.append("release of v1.7"))
    monkeypatch.setattr(scorecard_v13, "run_release", lambda: calls.append("release of v1.3"))
    monkeypatch.setattr(scorecard_v12, "run_release", lambda: calls.append("release of v1.2"))
    assert cli.main(["evaluate"]) == 0
    assert calls == ["baselines", "model on test", "limit", "release of v1.7"]
    calls.clear()
    assert cli.main(["evaluate", "--what", "limit"]) == 0 and calls == ["limit"]
    calls.clear()
    assert cli.main(["evaluate", "--what", "release"]) == 0 and calls == ["release of v1.7"]
