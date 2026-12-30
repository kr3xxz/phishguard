"""Tests for the evaluation protocol (threshold, metrics, slices) and the model pipelines."""

from __future__ import annotations

import hashlib
import json
import math

import numpy as np
import pandas as pd
import pytest

from phishguard import evaluate, model
from phishguard.features import build_feature_frame

# --------------------------------------------------------------------------------------------------
# threshold: lowest score t with at most max_fpr of the legitimate URLs at or above t
# --------------------------------------------------------------------------------------------------


def test_threshold_allows_exactly_the_permitted_number_of_false_positives():
    y = np.array([0] * 100 + [1] * 10)
    scores = np.array([i / 100 for i in range(100)] + [0.995] * 10)
    threshold = evaluate.threshold_at_fpr(y, scores, max_fpr=0.01)
    assert threshold == pytest.approx(0.99)  # one legitimate URL (0.99) is at or above it, 0.98 would allow two
    assert (scores[y == 0] >= threshold).mean() <= 0.01
    assert (scores[y == 1] >= threshold).mean() == 1.0


def test_threshold_moves_above_a_block_of_tied_legitimate_scores():
    y = np.array([0] * 100 + [1] * 4)
    scores = np.array([0.9] * 50 + [0.1] * 50 + [0.9, 0.9, 0.95, 0.97])
    assert evaluate.threshold_at_fpr(y, scores, max_fpr=0.01) == pytest.approx(0.95)


def test_threshold_is_infinite_when_every_url_has_the_same_score():
    y = np.array([0, 0, 0, 1, 1])
    scores = np.zeros(5)
    threshold = evaluate.threshold_at_fpr(y, scores, max_fpr=0.01)
    assert math.isinf(threshold)
    metrics = evaluate.operating_metrics(y, scores, threshold)
    assert metrics["recall"] == 0.0 and metrics["fpr"] == 0.0 and metrics["tp"] == 0


def test_threshold_with_zero_tolerance_sits_above_every_legitimate_score():
    y = np.array([0, 0, 0, 1, 1, 1])
    scores = np.array([0.2, 0.5, 0.7, 0.6, 0.8, 0.9])
    assert evaluate.threshold_at_fpr(y, scores, max_fpr=0.0) == pytest.approx(0.8)


def test_threshold_is_always_one_of_the_observed_scores():
    rng = np.random.default_rng(1)
    y = (rng.random(2000) < 0.4).astype(int)
    scores = np.clip(rng.normal(0.35 + 0.3 * y, 0.2), 0, 1)
    threshold = evaluate.threshold_at_fpr(y, scores, max_fpr=0.01)
    assert threshold in set(scores.tolist())
    assert (scores[y == 0] >= threshold).mean() <= 0.01
    lower = np.sort(scores[scores < threshold])[-1]
    assert (scores[y == 0] >= lower).mean() > 0.01  # any lower threshold breaks the limit


# --------------------------------------------------------------------------------------------------
# metrics
# --------------------------------------------------------------------------------------------------


def test_operating_metrics_on_a_hand_made_confusion_matrix():
    y = np.array([1, 1, 1, 0, 0, 0, 0, 0])
    scores = np.array([0.9, 0.8, 0.2, 0.7, 0.1, 0.1, 0.1, 0.1])
    metrics = evaluate.operating_metrics(y, scores, 0.5)
    assert (metrics["tp"], metrics["fn"], metrics["fp"], metrics["tn"]) == (2, 1, 1, 4)
    assert metrics["precision"] == pytest.approx(2 / 3)
    assert metrics["recall"] == pytest.approx(2 / 3)
    assert metrics["f1"] == pytest.approx(2 / 3)
    assert metrics["fpr"] == pytest.approx(0.2)
    assert metrics["threshold"] == 0.5


def test_ranking_metrics_are_one_for_perfect_scores_and_zero_roc_for_inverted_ones():
    y = np.array([0, 0, 0, 1, 1])
    perfect = evaluate.ranking_metrics(y, np.array([0.1, 0.2, 0.3, 0.8, 0.9]))
    inverted = evaluate.ranking_metrics(y, np.array([0.9, 0.8, 0.7, 0.2, 0.1]))
    assert perfect == {"pr_auc": pytest.approx(1.0), "roc_auc": pytest.approx(1.0)}
    assert inverted["roc_auc"] == pytest.approx(0.0)


def test_slice_metrics_cover_the_slices_named_in_the_protocol(tiny_frame):
    scores = tiny_frame["label"].to_numpy().astype(float)  # a perfect scorer
    slices = evaluate.slice_metrics(tiny_frame, scores, threshold=0.5)
    for name in (
        "bare", "deep", "legitimate_bare", "legitimate_deep", "legitimate_with_query",
        "legitimate_with_subdomain", "phishing_on_hosting_platform", "phishing_elsewhere",
        "phishing_without_largest_domain",
    ):
        assert name in slices, name
    assert slices["bare"]["rows"] == 200 and slices["deep"]["rows"] == 200
    assert slices["bare"]["recall"] == 1.0 and slices["deep"]["fpr"] == 0.0
    assert slices["legitimate_deep"]["rows"] == 100 and slices["legitimate_deep"]["fpr"] == 0.0
    assert slices["source:test"]["rows"] == 400


def test_evaluate_scores_chooses_the_threshold_when_none_is_given(tiny_frame):
    scores = np.where(tiny_frame["label"].to_numpy() == 1, 0.9, 0.1)
    report = evaluate.evaluate_scores(tiny_frame, scores)
    assert report["operating"]["threshold"] == pytest.approx(0.9)
    assert report["operating"]["recall"] == 1.0 and report["operating"]["fpr"] == 0.0
    assert report["ranking"]["pr_auc"] == pytest.approx(1.0)
    assert "bare" in report["slices"]


# --------------------------------------------------------------------------------------------------
# rule baseline
# --------------------------------------------------------------------------------------------------


def test_rule_classifier_counts_the_flags_that_fire():
    flags = np.array([[0, 0, 0], [1, 0, 0], [3, 1, 0], [1, 1, 2]], dtype=float)
    classifier = model.RuleScoreClassifier().fit(flags, np.array([0, 0, 1, 1]))
    assert classifier.decision_function(flags).tolist() == [0.0, 1.0, 2.0, 3.0]
    probabilities = classifier.predict_proba(flags)
    assert probabilities.shape == (4, 2)
    assert np.allclose(probabilities.sum(axis=1), 1.0)
    assert probabilities[:, 1].tolist() == pytest.approx([0.0, 1 / 3, 2 / 3, 1.0])
    assert classifier.predict(flags).tolist() == [0, 1, 1, 1]


# --------------------------------------------------------------------------------------------------
# pipelines
# --------------------------------------------------------------------------------------------------

BASELINE_KINDS = ("dummy", "rules", "lr_handcrafted", "lr_ngrams", "hgb_handcrafted", "final")
LEARNING_KINDS = ("lr_handcrafted", "lr_ngrams", "hgb_handcrafted", "final")


def _fit(kind, frame):
    return model.build_pipeline(kind, min_df=1, tld_min_frequency=1).fit(frame, frame["label"])


@pytest.mark.parametrize("kind", BASELINE_KINDS)
def test_pipeline_trains_and_gives_probabilities_between_0_and_1(kind, tiny_frame):
    pipeline = _fit(kind, tiny_frame)
    probabilities = pipeline.predict_proba(tiny_frame)
    assert probabilities.shape == (len(tiny_frame), 2)
    assert np.isfinite(probabilities).all()
    assert probabilities.min() >= 0.0 and probabilities.max() <= 1.0
    assert np.allclose(probabilities.sum(axis=1), 1.0, atol=1e-6)
    scores = model.phishing_scores(pipeline, tiny_frame)
    assert np.array_equal(scores, probabilities[:, 1])


@pytest.mark.parametrize("kind", BASELINE_KINDS)
def test_pipeline_gives_identical_output_when_trained_twice(kind, tiny_frame):
    first = model.phishing_scores(_fit(kind, tiny_frame), tiny_frame)
    second = model.phishing_scores(_fit(kind, tiny_frame), tiny_frame)
    assert np.array_equal(first, second)


@pytest.mark.parametrize("kind", LEARNING_KINDS)
def test_learning_pipelines_fit_the_tiny_dataset(kind, tiny_frame):
    pipeline = _fit(kind, tiny_frame)
    accuracy = (pipeline.predict(tiny_frame) == tiny_frame["label"]).mean()
    assert accuracy > 0.95


@pytest.mark.parametrize("kind", LEARNING_KINDS)
def test_pipelines_accept_urls_with_an_unseen_top_level_domain(kind, tiny_frame):
    pipeline = _fit(kind, tiny_frame)
    unseen = build_feature_frame(["https://www.example.museum/", "http://198.51.100.9/paypal/login.php?x=1"])
    probabilities = pipeline.predict_proba(unseen)
    assert probabilities.shape == (2, 2) and np.isfinite(probabilities).all()
    assert probabilities[1, 1] > probabilities[0, 1]


def test_rule_pipeline_scores_an_ip_and_brand_url_above_a_plain_home_page(tiny_frame):
    pipeline = _fit("rules", tiny_frame)
    frame = build_feature_frame(["https://www.wikipedia.org/", "http://192.168.1.10/paypal/login.php"])
    scores = model.phishing_scores(pipeline, frame)
    assert scores[0] == 0.0 and scores[1] > 0.0


def test_pipelines_ignore_columns_they_were_not_given(tiny_frame):
    pipeline = _fit("lr_handcrafted", tiny_frame)
    reference = model.phishing_scores(pipeline, tiny_frame)
    shuffled_labels = tiny_frame.assign(label=1 - tiny_frame["label"], url="x", domain="y", source="z")
    assert np.array_equal(model.phishing_scores(pipeline, shuffled_labels), reference)


def test_every_pipeline_kind_is_covered_by_these_tests():
    assert set(BASELINE_KINDS) == set(model.PIPELINE_KINDS)


def test_final_pipeline_scales_the_numeric_block_so_it_does_not_dominate(tiny_frame):
    pipeline = _fit("final", tiny_frame)
    numeric = pipeline.named_steps["columns"].named_transformers_["num"].transform(tiny_frame[model.NUMERIC_FEATURES])
    spread = np.asarray(numeric).std(axis=0)
    assert model.NUMERIC_BLOCK_WEIGHT == pytest.approx(1 / math.sqrt(len(model.NUMERIC_FEATURES)))
    assert np.allclose(spread[spread > 0], model.NUMERIC_BLOCK_WEIGHT, rtol=1e-3)


def test_baseline_pipeline_keeps_the_numeric_block_at_unit_scale(tiny_frame):
    pipeline = _fit("lr_handcrafted", tiny_frame)
    numeric = pipeline.named_steps["columns"].named_transformers_["num"].transform(tiny_frame[model.NUMERIC_FEATURES])
    spread = np.asarray(numeric).std(axis=0)
    assert np.allclose(spread[spread > 0], 1.0, rtol=1e-3)


def test_unknown_pipeline_kind_is_rejected():
    with pytest.raises(ValueError, match="unknown pipeline"):
        model.build_pipeline("magic")


def test_every_rule_feature_is_a_real_feature():
    from phishguard.features import FEATURE_NAMES

    assert set(model.RULE_FEATURES) <= set(FEATURE_NAMES)
    assert len(model.RULE_FEATURES) == len(set(model.RULE_FEATURES)) >= 10


def test_pandas_is_not_needed_to_carry_labels_into_fit(tiny_frame):
    pipeline = model.build_pipeline("lr_handcrafted", tld_min_frequency=1)
    pipeline.fit(tiny_frame, tiny_frame["label"].to_numpy())
    assert isinstance(tiny_frame, pd.DataFrame) and pipeline.predict(tiny_frame).shape == (len(tiny_frame),)


# --------------------------------------------------------------------------------------------------
# final model: fit, calibrate, thresholds, risk levels
# --------------------------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def tiny_trained(tiny_frame):
    """A small final model: fitted on three quarters of the tiny data, calibrated on the rest."""
    domains = tiny_frame["domain"].drop_duplicates().sample(frac=0.25, random_state=0)
    held = tiny_frame["domain"].isin(domains)
    return model.fit_final(
        tiny_frame[~held].reset_index(drop=True),
        tiny_frame[held].reset_index(drop=True),
        C=1.0,
        min_df=1,
        tld_min_frequency=1,
        calibration="sigmoid",
    )


def test_fit_final_gives_calibrated_probabilities_and_ordered_thresholds(tiny_trained, tiny_frame):
    probabilities = tiny_trained.probabilities(tiny_frame)
    assert probabilities.shape == (len(tiny_frame),)
    assert probabilities.min() >= 0.0 and probabilities.max() <= 1.0
    assert 0.0 < tiny_trained.threshold_low <= tiny_trained.threshold <= 1.0
    assert tiny_trained.calibration == "sigmoid"
    accuracy = ((probabilities >= tiny_trained.threshold) == (tiny_frame["label"] == 1)).mean()
    assert accuracy > 0.9


def test_fit_final_is_deterministic(tiny_frame, tiny_trained):
    domains = tiny_frame["domain"].drop_duplicates().sample(frac=0.25, random_state=0)
    held = tiny_frame["domain"].isin(domains)
    again = model.fit_final(
        tiny_frame[~held].reset_index(drop=True),
        tiny_frame[held].reset_index(drop=True),
        C=1.0,
        min_df=1,
        tld_min_frequency=1,
        calibration="sigmoid",
    )
    assert np.array_equal(again.probabilities(tiny_frame), tiny_trained.probabilities(tiny_frame))
    assert again.threshold == tiny_trained.threshold and again.threshold_low == tiny_trained.threshold_low


def test_risk_levels_follow_the_two_thresholds():
    trained = model.TrainedModel(pipeline=None, calibrator=None, threshold=0.8, threshold_low=0.3, calibration="sigmoid", version="t")
    assert [trained.risk_level(p) for p in (0.0, 0.29, 0.3, 0.5, 0.79, 0.8, 1.0)] == [
        "Low", "Low", "Medium", "Medium", "Medium", "High", "High",
    ]
    assert [trained.label(p) for p in (0.79, 0.8)] == ["legitimate", "phishing"]


def test_choose_calibration_returns_one_of_the_two_methods(tiny_frame):
    pipeline = model.build_pipeline("final", min_df=1, tld_min_frequency=1).fit(tiny_frame, tiny_frame["label"])
    method, table = model.choose_calibration(pipeline, tiny_frame, n_splits=3)
    assert method in ("sigmoid", "isotonic")
    assert set(table) == {"sigmoid", "isotonic"}
    for scores in table.values():
        assert scores["log_loss"] >= 0.0 and 0.0 <= scores["brier"] <= 1.0


def test_tune_scores_every_grid_point_with_grouped_folds(tiny_frame):
    best, table = model.tune(tiny_frame, grid=[{"C": 0.1}, {"C": 1.0}], n_splits=3, min_df=1, tld_min_frequency=1)
    assert best in ({"C": 0.1}, {"C": 1.0})
    assert [row["params"] for row in table] == [{"C": 0.1}, {"C": 1.0}]
    for row in table:
        assert len(row["fold_pr_auc"]) == 3
        assert 0.0 <= row["mean_pr_auc"] <= 1.0
    assert best == max(table, key=lambda row: row["mean_pr_auc"])["params"]


# --------------------------------------------------------------------------------------------------
# saving and hash-verified loading
# --------------------------------------------------------------------------------------------------


def test_saved_model_loads_back_and_predicts_the_same(tiny_trained, tiny_frame, tmp_path):
    metadata = model.save_model(tiny_trained, {"note": "test"}, tmp_path)
    model_file = tmp_path / metadata["model_file"]
    assert model_file.is_file() and (tmp_path / "metadata.json").is_file()
    assert metadata["model_sha256"] == hashlib.sha256(model_file.read_bytes()).hexdigest()
    assert metadata["note"] == "test"
    for key in ("threshold", "threshold_low", "calibration", "model_version", "features", "sklearn_version"):
        assert key in metadata

    loaded, loaded_metadata = model.load_model(tmp_path)
    assert loaded_metadata == json.loads((tmp_path / "metadata.json").read_text(encoding="utf-8"))
    assert np.array_equal(loaded.probabilities(tiny_frame), tiny_trained.probabilities(tiny_frame))
    assert loaded.threshold == tiny_trained.threshold


def test_a_tampered_model_file_is_refused_before_it_is_unpickled(tiny_trained, tmp_path, monkeypatch):
    metadata = model.save_model(tiny_trained, {}, tmp_path)
    model_file = tmp_path / metadata["model_file"]
    model_file.write_bytes(model_file.read_bytes() + b"\x00")

    def explode(*args, **kwargs):
        raise AssertionError("a file with the wrong hash must never be unpickled")

    monkeypatch.setattr(model.joblib, "load", explode)
    with pytest.raises(model.ModelIntegrityError, match="SHA-256"):
        model.load_model(tmp_path)


def test_metadata_without_a_hash_is_refused(tiny_trained, tmp_path):
    model.save_model(tiny_trained, {}, tmp_path)
    metadata_path = tmp_path / "metadata.json"
    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    del metadata["model_sha256"]
    metadata_path.write_text(json.dumps(metadata), encoding="utf-8")
    with pytest.raises(model.ModelIntegrityError):
        model.load_model(tmp_path)


def test_missing_model_or_metadata_is_reported_as_not_found(tiny_trained, tmp_path):
    with pytest.raises(model.ModelNotFoundError):
        model.load_model(tmp_path)
    metadata = model.save_model(tiny_trained, {}, tmp_path)
    (tmp_path / metadata["model_file"]).unlink()
    with pytest.raises(model.ModelNotFoundError):
        model.load_model(tmp_path)


# --------------------------------------------------------------------------------------------------
# final evaluation: error analysis, challenge set, report and figures
# --------------------------------------------------------------------------------------------------


def test_error_analysis_lists_the_worst_errors_and_groups_all_of_them_into_patterns():
    urls = [
        "https://www.plainshop.com",                       # legitimate, scored high -> false positive (bare)
        "https://blog.example-site.org/login",             # legitimate, scored high -> false positive (sign-in words)
        "https://www.quietnews.com/2023/a-calm-story",     # legitimate, scored low  -> correct
        "http://www.ordinarylooking.com",                  # phishing, scored low   -> false negative (bare domain)
        "http://files.ordinary-site.net/a/b.php?x=1",      # phishing, scored low   -> false negative (deep)
        "http://198.51.100.7/paypal/login.php",            # phishing, scored high  -> correct
    ]
    frame = build_feature_frame(urls)
    frame["url"] = urls
    frame["label"] = [0, 0, 0, 1, 1, 1]
    frame["source"] = "test"
    frame["domain"] = "x"
    probabilities = np.array([0.95, 0.90, 0.05, 0.02, 0.10, 0.99])

    analysis = evaluate.error_analysis(frame, probabilities, threshold=0.5, worst=25)

    assert analysis["false_positives"]["count"] == 2 and analysis["false_negatives"]["count"] == 2
    worst_fp = analysis["false_positives"]["worst"]
    assert [row["probability"] for row in worst_fp] == [0.95, 0.90]          # highest first
    assert [row["probability"] for row in analysis["false_negatives"]["worst"]] == [0.02, 0.10]  # lowest first
    assert worst_fp[0]["url"] == "hxxps://www[.]plainshop[.]com"             # never a clickable link
    assert all(row["pattern"] for row in worst_fp)
    for kind in ("false_positives", "false_negatives"):
        patterns = analysis[kind]["patterns"]
        assert sum(pattern["count"] for pattern in patterns) == analysis[kind]["count"]
        assert all(pattern["count"] > 0 and pattern["example"].startswith("hxxp") for pattern in patterns)
    names = {pattern["pattern"] for pattern in analysis["false_negatives"]["patterns"]}
    assert "bare ordinary-looking domain (nothing after the host, no subdomain)" in names


def test_challenge_set_is_scored_with_accuracy_and_a_list_of_misses(tiny_model_dir, tmp_path):
    challenge = tmp_path / "challenge.csv"
    challenge.write_text(
        "url,label,category,note\n"
        "http://198.51.100.9/paypal/login.php?id=abc123&e=user1@example.org,phishing,ip_host,made up\n"
        "https://www.gardenbooks12.com,legitimate,homepage,made up\n"
        "https://www.riverstone3.org,phishing,impossible,deliberately mislabelled so that there is a miss\n",
        encoding="utf-8",
    )
    report = evaluate.run_challenge(challenge, model_dir=tiny_model_dir)
    assert report["rows"] == 3 and report["correct"] == 2
    assert report["accuracy"] == pytest.approx(2 / 3)
    assert report["by_label"]["phishing"] == {"rows": 2, "correct": 1}
    assert report["by_label"]["legitimate"] == {"rows": 1, "correct": 1}
    assert report["by_category"]["impossible"] == {"rows": 1, "correct": 0}
    assert [miss["category"] for miss in report["misses"]] == ["impossible"]
    assert report["misses"][0]["predicted"] == "legitimate" and report["misses"][0]["url"].startswith("hxxps://")


def test_the_real_challenge_file_has_at_least_40_made_up_or_well_known_urls():
    from phishguard import config
    from phishguard.features import validate_url

    rows = pd.read_csv(config.CHALLENGE_PATH, keep_default_na=False)
    assert list(rows.columns) == ["url", "label", "category", "note"]
    assert len(rows) >= 40 and not rows["url"].duplicated().any()
    assert set(rows["label"]) == {"phishing", "legitimate"}
    assert rows["label"].value_counts().min() >= 15
    assert all(validate_url(url).ok for url in rows["url"])


def test_evaluate_model_writes_the_report_and_every_figure(tiny_model_dir, tiny_frame, tmp_path):
    report = evaluate.evaluate_model(
        split="validation", frame=tiny_frame, model_dir=tiny_model_dir, reports_dir=tmp_path, figures_dir=tmp_path / "figures"
    )
    assert report["split"] == "validation" and report["rows"] == len(tiny_frame)
    for key in ("ranking", "operating", "slices", "medium_band", "errors", "challenge", "importance"):
        assert key in report, key
    assert 0.0 <= report["operating"]["fpr"] <= 1.0
    assert (tmp_path / "validation_analysis.md").is_file() and (tmp_path / "validation_analysis.json").is_file()
    for name in ("roc", "pr", "confusion_matrix", "reliability", "feature_importance"):
        assert (tmp_path / "figures" / f"validation_{name}.png").stat().st_size > 5_000, name
    text = (tmp_path / "validation_analysis.md").read_text(encoding="utf-8")
    assert "http://" not in text and "https://" not in text  # every URL in the report is defanged


def test_the_test_split_report_of_a_later_release_says_that_the_split_was_used_before():
    import json

    from phishguard import config, reporting

    saved = config.REPORTS_DIR / "final_evaluation.json"
    if not saved.is_file():
        pytest.skip("run scripts/run_all.ps1 first")
    report = json.loads(saved.read_text(encoding="utf-8"))
    later = reporting.render_evaluation_markdown({**report, "split": "test", "model_version": "1.1"})
    assert later.startswith("# Evaluation on the test split, second use")
    assert "second use, slightly optimistic" in later and "v11_scorecard.md" in later
    first = reporting.render_evaluation_markdown({**report, "split": "test", "model_version": "1.0"})
    assert first.startswith("# Final evaluation on the test split") and "second use" not in first
    analysis = reporting.render_evaluation_markdown({**report, "split": "validation", "model_version": "1.1"})
    assert analysis.startswith("# Analysis on the validation split") and "second use" not in analysis
    # v1.2: a third use, and the independent check is the hold-out of the v1.2 scorecard
    third = reporting.render_evaluation_markdown({**report, "split": "test", "model_version": "1.2"})
    assert third.startswith("# Evaluation on the test split, third use")
    assert "**Label: third use.**" in third and "v12_scorecard.md" in third
    assert "second use" not in third and "v11_scorecard.md" not in third


def test_block_importance_covers_every_input_of_the_model(tiny_model_dir, tiny_frame):
    from phishguard import explain

    trained, _ = model.load_model(tiny_model_dir)
    importance = explain.block_importance(trained, tiny_frame)
    names = [row["name"] for row in importance]
    assert "top-level domain" in names and "character n-grams" in names
    assert set(model.NUMERIC_FEATURES) <= set(names)
    assert all(row["mean_abs_contribution"] >= 0 for row in importance)
    assert importance == sorted(importance, key=lambda row: -row["mean_abs_contribution"])


# --------------------------------------------------------------------------------------------------
# v1.1: the threshold may not re-spend on one group what a new signal saved on another
# --------------------------------------------------------------------------------------------------


def test_guarded_threshold_is_the_plain_one_when_the_group_is_within_its_limit():
    y_true = np.array([0] * 100 + [1] * 10)
    scores = np.concatenate([np.linspace(0.0, 0.5, 100), np.linspace(0.6, 0.9, 10)])
    group = np.zeros(110, dtype=bool)
    group[:50] = True  # the low-scoring half of the legitimate rows
    plain = evaluate.threshold_at_fpr(y_true, scores, 0.05)
    assert evaluate.threshold_with_guard(y_true, scores, 0.05, group, 0.0) == plain


def test_guarded_threshold_rises_until_the_group_is_within_its_limit():
    # ten legitimate rows; the four highest scores belong to the guarded group
    y_true = np.array([0] * 10 + [1] * 5)
    scores = np.array([0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.75, 0.8, 0.85, 0.72, 0.78, 0.9, 0.95, 0.99])
    group = np.array([False] * 6 + [True] * 4 + [False] * 5)
    plain = evaluate.threshold_at_fpr(y_true, scores, 0.30)  # three false positives allowed
    assert plain == 0.72  # the lowest observed score with three legitimate rows at or above it
    # the group may have at most one of its four rows flagged (25%): the threshold has to rise
    guarded = evaluate.threshold_with_guard(y_true, scores, 0.30, group, 0.25)
    assert guarded == 0.85
    flagged = scores >= guarded
    assert flagged[group & (y_true == 0)].mean() <= 0.25 and flagged[y_true == 0].mean() <= 0.30


def test_guarded_threshold_never_goes_below_the_plain_one_and_ignores_phishing_rows_in_the_group():
    rng = np.random.default_rng(3)
    y_true = rng.integers(0, 2, 400)
    scores = np.clip(rng.normal(0.35 + 0.3 * y_true, 0.2), 0, 1)
    group = rng.random(400) < 0.5
    plain = evaluate.threshold_at_fpr(y_true, scores, 0.05)
    guarded = evaluate.threshold_with_guard(y_true, scores, 0.05, group, 0.02)
    assert guarded >= plain
    assert (scores[group & (y_true == 0)] >= guarded).mean() <= 0.02
    assert evaluate.threshold_with_guard(y_true, scores, 0.05, group & (y_true == 1), 0.0) == plain


def test_guarded_threshold_is_infinite_when_nothing_satisfies_the_limit():
    y_true = np.array([0, 0, 1, 1])
    assert evaluate.threshold_with_guard(y_true, np.array([0.5, 0.5, 0.5, 0.5]), 0.0, np.array([True, True, False, False]), 0.0) == float("inf")
