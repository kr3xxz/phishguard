"""The v1.1 scorecard: targeted sets scored into risk levels, and a labelled set with popularity slices."""

from __future__ import annotations

import pytest

from phishguard import scorecard

SET_TEXT = (
    "url,label,category,note\n"
    "http://198.51.100.9/paypal/login.php,phishing,ip_host,invented\n"
    "https://www.gardenbooks12.com,legitimate,home_page,invented\n"
    "https://www.citymuseum7.org,legitimate,home_page,invented\n"
    "not a url,legitimate,junk,cannot be analysed\n"
)


@pytest.fixture()
def tiny_set(tmp_path):
    path = tmp_path / "tiny_set.csv"
    path.write_text(SET_TEXT, encoding="utf-8", newline="\n")
    return path


def test_a_targeted_set_is_counted_by_risk_level(tiny_set, tiny_model_dir):
    report = scorecard.run_targeted(tiny_set, model_dir=tiny_model_dir)
    assert report["rows"] == 4 and report["errors"] == 1
    assert report["high"] + report["medium"] + report["low"] + report["errors"] == 4
    assert report["share_high"] == report["high"] / 4
    assert report["share_medium_or_high"] == (report["high"] + report["medium"]) / 4
    first, second = report["items"][0], report["items"][1]
    assert (first["label"], first["risk_level"]) == ("phishing", "High")
    assert second["label"] == "legitimate"
    assert report["items"][3]["risk_level"] is None and report["items"][3]["error"]


def test_a_targeted_set_is_also_counted_per_category(tiny_set, tiny_model_dir):
    report = scorecard.run_targeted(tiny_set, model_dir=tiny_model_dir)
    assert {name: entry["rows"] for name, entry in report["by_category"].items()} == {
        "ip_host": 1, "home_page": 2, "junk": 1,
    }
    assert report["by_category"]["ip_host"]["high"] == 1
    assert sum(entry["high"] for entry in report["by_category"].values()) == report["high"]


def test_urls_in_a_targeted_report_are_defanged(tiny_set, tiny_model_dir):
    report = scorecard.run_targeted(tiny_set, model_dir=tiny_model_dir)
    assert report["items"][0]["url"] == "hxxp://198[.]51[.]100[.]9/paypal/login[.]php"


def test_defanging_also_breaks_an_address_carried_inside_a_url():
    from phishguard.evaluate import defang

    assert defang("http://198.51.100.9/paypal/login.php") == "hxxp://198[.]51[.]100[.]9/paypal/login[.]php"
    carried = defang("https://a.example/login?next=https://b.example/x&u=HTTP://c.example")
    assert carried == "hxxps://a[.]example/login?next=hxxps://b[.]example/x&u=hxxp://c[.]example"
    assert "http://" not in carried.lower() and "https://" not in carried.lower()
    assert defang("example.com/path") == "example[.]com/path"  # no scheme, nothing to rewrite


def test_a_labelled_set_is_scored_at_the_thresholds_stored_in_the_model(tiny_frame, tiny_model_dir):
    from phishguard import model

    trained, _ = model.load_model(tiny_model_dir)
    report = scorecard.score_frame(tiny_frame, model_dir=tiny_model_dir)
    assert report["rows"] == len(tiny_frame)
    assert report["operating"]["threshold"] == trained.threshold
    assert 0.0 <= report["ranking"]["pr_auc"] <= 1.0
    assert set(report["levels"]) == {"legitimate", "phishing"}
    assert sum(report["levels"]["legitimate"].values()) == pytest.approx(1.0)
    assert report["medium_or_high"]["fpr"] >= report["operating"]["fpr"]


def test_a_table_is_featurised_with_the_list_of_the_model_that_scores_it(tiny_urls, tiny_model_dir, tmp_path):
    import pandas as pd

    from phishguard import model, reputation
    from phishguard.features import build_feature_frame

    legitimate = sorted(set(tiny_urls.loc[tiny_urls["label"] == 0, "domain"]))[:60]
    path = tmp_path / "popular_domains_tiny.txt"
    path.write_text("".join(f"{domain}\n" for domain in legitimate), encoding="utf-8", newline="\n")
    popular = reputation.PopularDomains.from_file(path, reputation.sha256_file(path))
    frame = pd.concat([tiny_urls, build_feature_frame(tiny_urls["url"].tolist(), popular)], axis=1)
    held = frame["domain"].isin(frame["domain"].drop_duplicates().sample(frac=0.25, random_state=0))
    trained = model.fit_final(frame[~held].reset_index(drop=True), frame[held].reset_index(drop=True),
                              C=1.0, min_df=1, tld_min_frequency=1, calibration="sigmoid", popular=popular)
    model.save_model(trained, {}, tmp_path)

    table = pd.DataFrame({"url": [f"https://www.{legitimate[0]}/login", "https://unknown-shop.example/login"], "label": [0, 1]})
    with_list = scorecard.feature_frame_for(table, model_dir=tmp_path)
    assert with_list["url"].tolist() == table["url"].tolist() and with_list["label"].tolist() == [0, 1]
    assert with_list["popular_main_1k"].tolist() == [1.0, 0.0]  # the model's own list decides
    assert with_list["sign_in_words_unvouched"].tolist() == [0.0, 1.0]
    without = scorecard.feature_frame_for(table, model_dir=tiny_model_dir)  # a model that carries no list
    assert without["popular_main_1k"].tolist() == [0.0, 0.0]


def test_popularity_slices_split_each_class_into_ranked_and_unranked(tiny_frame, tiny_model_dir):
    legitimate_domains = sorted(set(tiny_frame.loc[tiny_frame["label"] == 0, "domain"]))
    ranks = {domain: position + 1 for position, domain in enumerate(legitimate_domains[:50])}
    report = scorecard.score_frame(tiny_frame, model_dir=tiny_model_dir, ranks=ranks)
    popularity = report["popularity"]
    n_legitimate = int((tiny_frame["label"] == 0).sum())
    assert popularity["legitimate_ranked"]["rows"] + popularity["legitimate_unranked"]["rows"] == n_legitimate
    assert popularity["legitimate_ranked"]["rows"] == int(tiny_frame["domain"].isin(ranks).sum())
    assert popularity["phishing_ranked"]["rows"] == 0 and popularity["phishing_ranked"]["rate"] is None
    assert 0.0 <= popularity["phishing_unranked"]["rate"] <= 1.0
    assert "popularity" not in scorecard.score_frame(tiny_frame, model_dir=tiny_model_dir)


# --------------------------------------------------------------------------------------------------
# the target table of the v1.1 brief
# --------------------------------------------------------------------------------------------------


def _summary(*, signin=(15, 12), lookalikes=118, hosted=78, recall=0.757, fpr=0.0099, pr_auc=0.9465, holdout=0.93) -> dict:
    """A scorecard summary with the numbers a test cares about (sign-in set: High and Medium counts)."""
    def part(rows: int, high: int, medium: int = 0) -> dict:
        return {"rows": rows, "high": high, "medium": medium, "low": rows - high - medium, "errors": 0,
                "share_high": high / rows, "share_medium_or_high": (high + medium) / rows}

    result = {
        "targeted": {"legit_signin": part(440, *signin), "lookalike_tricks": part(118, lookalikes), "hosted_phishing": part(78, hosted)},
        "validation": {"pr_auc": pr_auc, "recall": recall, "fpr": fpr},
    }
    if holdout is not None:
        result["holdout"] = {"pr_auc": holdout}
    return result


V10 = _summary(signin=(374, 28), lookalikes=117, hosted=78, recall=0.7635, fpr=0.0100, pr_auc=0.9445, holdout=0.9193)


def _verdicts(now: dict) -> list[str]:
    return [line["verdict"] for line in scorecard.targets(now, V10)]


def test_the_target_table_has_one_line_per_measurable_target_with_both_releases():
    lines = scorecard.targets(_summary(), V10)
    assert [line["verdict"] for line in lines] == ["PASS"] * 7
    first = lines[0]
    assert set(first) == {"target", "v1.0", "v1.1", "verdict"}
    assert "5%" in first["target"] and first["v1.0"] == "85.00% (374 of 440)" and first["v1.1"] == "3.41% (15 of 440)"
    assert lines[1]["v1.1"] == "6.14% (27 of 440)"
    assert lines[2]["v1.0"] == "99.15% (117 of 118)" and lines[2]["v1.1"] == "100.00% (118 of 118)"
    assert lines[5]["v1.1"] == "75.70% (-0.65 points)"
    assert lines[6]["v1.0"] == "0.9193 (validation 0.9445, difference -0.0252)"
    assert lines[6]["v1.1"] == "0.9300 (validation 0.9465, difference -0.0165)"


@pytest.mark.parametrize(
    "changes, failing",
    [
        ({"signin": (23, 0)}, 0),  # 5.23% at High
        ({"signin": (22, 0)}, None),  # exactly 5% is still inside the target
        ({"signin": (10, 35)}, 1),  # 10.23% at Medium or High
        ({"lookalikes": 116}, 2),  # 98.3%: above 95%, but a drop from v1.0
        ({"hosted": 77}, 3),
        ({"fpr": 0.0101}, 4),
        ({"recall": 0.7434}, 5),  # 2.01 points lower
        ({"recall": 0.7436}, None),  # 1.99 points lower
        ({"holdout": 0.9264}, 6),  # 0.0201 below validation
        ({"holdout": 0.9266}, None),
    ],
)
def test_each_target_fails_on_its_own_number_and_only_then(changes, failing):
    expected = ["PASS"] * 7
    if failing is not None:
        expected[failing] = "FAIL"
    assert _verdicts(_summary(**changes)) == expected


def test_a_look_alike_set_below_95_percent_fails_even_without_a_drop():
    weak_v10 = _summary(signin=(374, 28), lookalikes=110, recall=0.7635, fpr=0.01, pr_auc=0.9445, holdout=0.9193)
    assert scorecard.targets(_summary(lookalikes=111), weak_v10)[2]["verdict"] == "FAIL"  # 94.07%
    assert scorecard.targets(_summary(lookalikes=113), weak_v10)[2]["verdict"] == "PASS"  # 95.76%


def test_the_hold_out_target_is_not_verified_until_the_hold_out_has_been_scored():
    lines = scorecard.targets(_summary(holdout=None), V10)
    assert lines[6]["verdict"] == "NOT VERIFIED" and lines[6]["v1.1"] == "not scored"
    assert [line["verdict"] for line in lines[:6]] == ["PASS"] * 6


def test_the_frozen_v10_baseline_files_have_not_been_edited():
    import json

    from phishguard import config
    from phishguard.integrity import sha256_file

    assert sha256_file(config.BASELINE_V10_PATH) == config.BASELINE_V10_SHA256
    assert sha256_file(config.BASELINE_V10_SLICES_PATH) == config.BASELINE_V10_SLICES_SHA256
    frozen = json.loads(config.BASELINE_V10_PATH.read_text(encoding="utf-8"))
    slices = json.loads(config.BASELINE_V10_SLICES_PATH.read_text(encoding="utf-8"))
    assert slices["model_sha256"] == frozen["model_sha256"] and slices["model_version"] == "1.0"
    for name in ("validation", "test", "holdout"):  # the two files describe the same run
        assert slices[name]["bare"]["rows"] + slices[name]["deep"]["rows"] == frozen[name]["rows"]
    assert slices["holdout"]["legitimate_with_subdomain"]["fpr"] == pytest.approx(0.5016, abs=1e-4)
    assert scorecard.targets(frozen, frozen)[0]["v1.0"] == "85.00% (374 of 440)"  # the real baseline fits the table


# --------------------------------------------------------------------------------------------------
# the hold-out is a first look only once
# --------------------------------------------------------------------------------------------------


def test_every_model_scored_on_the_hold_out_is_put_on_record_once(tmp_path):
    first = scorecard.record_holdout_use("a" * 64, "1.1", tmp_path)
    assert first == [{"model_version": "1.1", "model_sha256": "a" * 64}]
    assert scorecard.record_holdout_use("a" * 64, "1.1", tmp_path) == first  # the same model again reproduces a number
    second = scorecard.record_holdout_use("b" * 64, "1.1", tmp_path)
    assert [use["model_sha256"] for use in second] == ["a" * 64, "b" * 64]
    assert scorecard.holdout_uses(tmp_path) == second
    assert scorecard.holdout_uses(tmp_path / "nothing-here") == []


def test_the_record_is_kept_by_recipe_so_that_a_rebuild_on_other_hardware_is_not_a_second_use(tmp_path):
    # the same data, list and settings can give a model file with other bytes on another CPU
    first = scorecard.record_holdout_use("a" * 64, "1.1", tmp_path, recipe="r" * 64)
    assert first == [{"model_version": "1.1", "model_sha256": "a" * 64, "recipe_sha256": "r" * 64}]
    assert scorecard.record_holdout_use("a" * 64, "1.1", tmp_path, recipe="r" * 64) == first
    rebuilt = scorecard.record_holdout_use("b" * 64, "1.1", tmp_path, recipe="r" * 64)
    assert rebuilt == [{"model_version": "1.1", "model_sha256": "a" * 64, "recipe_sha256": "r" * 64, "rebuilt_as": ["b" * 64]}]
    assert scorecard.record_holdout_use("b" * 64, "1.1", tmp_path, recipe="r" * 64) == rebuilt  # and only once
    # a changed feature, training row, list or setting is another recipe: that is a second use
    changed = scorecard.record_holdout_use("c" * 64, "1.1", tmp_path, recipe="s" * 64)
    assert [use["recipe_sha256"] for use in changed] == ["r" * 64, "s" * 64]


def test_an_entry_from_before_recipes_were_recorded_gets_the_recipe_of_its_model(tmp_path):
    scorecard.record_holdout_use("a" * 64, "1.1", tmp_path)
    assert scorecard.record_holdout_use("a" * 64, "1.1", tmp_path, recipe="r" * 64) == [
        {"model_version": "1.1", "model_sha256": "a" * 64, "recipe_sha256": "r" * 64}
    ]


def test_the_recipe_follows_what_the_model_sees_and_not_the_bytes_of_its_file(tiny_frame, tiny_model_dir, tmp_path, monkeypatch):
    from phishguard import model

    frames = {"train": tiny_frame, "validation": tiny_frame.iloc[:100].reset_index(drop=True)}
    recipe = scorecard.recipe_fingerprint(tiny_model_dir, frames=frames)
    assert len(recipe) == 64 and recipe == scorecard.recipe_fingerprint(tiny_model_dir, frames=frames)

    # another file hash, same data and settings: the same recipe
    real_load = model.load_model

    def other_bytes(model_dir=None):
        trained, metadata = real_load(model_dir)
        return trained, {**metadata, "model_sha256": "f" * 64, "trained_at": "another day", "training_seconds": 1.0}

    monkeypatch.setattr(model, "load_model", other_bytes)
    assert scorecard.recipe_fingerprint(tiny_model_dir, frames=frames) == recipe
    monkeypatch.setattr(model, "load_model", real_load)

    # one feature value, one label, one training row less, or one setting: another recipe
    value = frames["train"].copy()
    value.loc[0, "url_length"] += 1
    label = frames["train"].copy()
    label.loc[0, "label"] = 1 - label.loc[0, "label"]
    shorter = frames["train"].iloc[1:].reset_index(drop=True)
    for changed in (value, label, shorter):
        assert scorecard.recipe_fingerprint(tiny_model_dir, frames={**frames, "train": changed}) != recipe
    moved = frames["validation"].copy()
    moved.loc[0, "url_norm"] = moved.loc[0, "url_norm"] + "x"
    assert scorecard.recipe_fingerprint(tiny_model_dir, frames={**frames, "validation": moved}) != recipe

    def other_setting(model_dir=None):
        trained, metadata = real_load(model_dir)
        return trained, {**metadata, "params": {"C": 10.0}}

    monkeypatch.setattr(model, "load_model", other_setting)
    assert scorecard.recipe_fingerprint(tiny_model_dir, frames=frames) != recipe


# --------------------------------------------------------------------------------------------------
# where the popularity credit goes
# --------------------------------------------------------------------------------------------------


def test_every_url_falls_into_one_reputation_group(tiny_model_dir):
    import pandas as pd

    from phishguard import reputation
    from phishguard.features import build_feature_frame

    popular = reputation.PopularDomains(["github.com", "midsize.com", "github.io"])
    urls = ["https://github.com/login", "https://login.midsize.com/", "https://dashboard.midsize.com/login",
            "https://someone.github.io/paypal/login", "https://paypal.midsize.com/login", "http://192.168.1.10/login.php",
            "https://unknown-shop.example/login"]
    table = pd.DataFrame({"url": urls, "label": [0, 0, 0, 1, 1, 1, 1], "source": "invented",
                          "domain": ["github.com", "midsize.com", "midsize.com", "github.io", "midsize.com", "192.168.1.10", "unknown-shop.example"]})
    frame = pd.concat([table, build_feature_frame(urls, popular)], axis=1)
    assert scorecard.reputation_groups(frame, popular) == [
        "credited", "credited", "other_subdomain", "user_content", "trick", "trick", "not_popular",
    ]
    # without a list nothing is popular; an IP address and a user-content platform are still what they are
    assert scorecard.reputation_groups(frame, None) == [
        "not_popular", "not_popular", "not_popular", "user_content", "not_popular", "trick", "not_popular",
    ]
    report = scorecard.score_frame(frame, model_dir=tiny_model_dir, popular=popular)
    groups = report["reputation"]
    assert set(groups) == {name for name, _ in scorecard.REPUTATION_GROUPS}
    assert groups["credited"]["legitimate"]["rows"] == 2 and groups["credited"]["phishing"]["rows"] == 0
    assert groups["trick"]["phishing"]["rows"] == 2 and groups["other_subdomain"]["legitimate"]["rows"] == 1
    assert sum(group[side]["rows"] for group in groups.values() for side in ("legitimate", "phishing")) == len(urls)


def test_a_labelled_set_can_carry_its_worst_errors(tiny_frame, tiny_model_dir):
    report = scorecard.score_frame(tiny_frame, model_dir=tiny_model_dir, errors=True)
    assert set(report["errors"]) == {"threshold", "false_positives", "false_negatives"}
    assert "errors" not in scorecard.score_frame(tiny_frame, model_dir=tiny_model_dir)
    for kind in ("false_positives", "false_negatives"):  # every error is kept, so that any count can be redone from the file
        group = report["errors"][kind]
        assert len(group["all"]) == group["count"] and group["all"][: len(group["worst"])] == group["worst"]
        assert all("://" not in row["url"] or row["url"].startswith("hxxp") for row in group["all"])


def test_an_ordinary_error_analysis_keeps_only_the_worst_rows(tiny_frame, tiny_model_dir):
    from phishguard import evaluate, model

    trained, _ = model.load_model(tiny_model_dir)
    analysis = evaluate.error_analysis(tiny_frame, trained.probabilities(tiny_frame), trained.threshold)
    assert "all" not in analysis["false_positives"] and "all" not in analysis["false_negatives"]


# --------------------------------------------------------------------------------------------------
# the written report
# --------------------------------------------------------------------------------------------------


def _card(tiny_frame, tiny_model_dir, tiny_set, with_holdout: bool = True) -> dict:
    from phishguard import config, evaluate

    labelled = scorecard.score_frame(tiny_frame, model_dir=tiny_model_dir, ranks={}, errors=True)
    challenge = evaluate.run_challenge(model_dir=tiny_model_dir)
    card = {
        "targeted": {name: scorecard.run_targeted(tiny_set, tiny_model_dir) for name in config.TARGETED_SETS},
        "validation": labelled, "test": labelled,
        "challenge": {key: challenge[key] for key in ("rows", "correct", "by_label", "by_category", "misses")},
        "model_version": labelled["model_version"], "model_sha256": labelled["model_sha256"],
    }
    if with_holdout:
        card["holdout"] = labelled
    return card


def test_the_report_states_every_verdict_and_labels_the_second_use_of_the_test_split(tiny_frame, tiny_model_dir, tiny_set):
    from phishguard import reporting

    card = _card(tiny_frame, tiny_model_dir, tiny_set)
    card["targets"] = scorecard.targets(scorecard.summary(card), V10)
    card["holdout_uses"] = [{"model_version": card["model_version"], "model_sha256": card["model_sha256"]}]
    text = reporting.render_scorecard_markdown(card, V10)
    for line in card["targets"]:
        assert f"| {line['target']} | {line['v1.0']} | {line['v1.1']} | {line['verdict']} |" in text
    assert "second use, slightly optimistic" in text
    assert "The hold-out has been scored with one model" in text
    assert "hxxp://198[.]51[.]100[.]9/paypal/login[.]php" not in text or "http://198.51.100.9" not in text  # never a live link
    assert "http://" not in text and "https://" not in text


def test_the_report_says_so_when_a_second_model_has_seen_the_hold_out(tiny_frame, tiny_model_dir, tiny_set):
    from phishguard import reporting

    card = _card(tiny_frame, tiny_model_dir, tiny_set)
    card["targets"] = scorecard.targets(scorecard.summary(card), V10)
    card["holdout_uses"] = [{"model_version": "1.1", "model_sha256": "a" * 64},
                            {"model_version": card["model_version"], "model_sha256": card["model_sha256"]}]
    text = reporting.render_scorecard_markdown(card, V10)
    assert "WARNING" in text and "2 different models" in text


def test_the_report_calls_a_rebuild_of_the_same_recipe_a_rebuild_and_not_a_second_model(tiny_frame, tiny_model_dir, tiny_set):
    from phishguard import reporting

    card = _card(tiny_frame, tiny_model_dir, tiny_set)
    card["targets"] = scorecard.targets(scorecard.summary(card), V10)
    card["holdout_uses"] = [{"model_version": "1.1", "model_sha256": "a" * 64, "recipe_sha256": "r" * 64,
                             "rebuilt_as": [card["model_sha256"]]}]
    text = reporting.render_scorecard_markdown(card, V10)
    assert "The hold-out has been scored with one model" in text and "WARNING" not in text
    assert "a rebuild of it" in text and "aaaaaaaaaaaaaaaa" in text


def test_the_report_without_the_hold_out_marks_that_target_not_verified(tiny_frame, tiny_model_dir, tiny_set):
    from phishguard import reporting

    card = _card(tiny_frame, tiny_model_dir, tiny_set, with_holdout=False)
    card["targets"] = scorecard.targets(scorecard.summary(card), V10)
    card["holdout_uses"] = []
    text = reporting.render_scorecard_markdown(card, V10)
    assert "| NOT VERIFIED |" in text and "The hold-out has not been scored" in text
