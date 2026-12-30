"""v1.1: a saved model travels with the list of widely used domains it was trained with."""

from __future__ import annotations

import json

import pandas as pd
import pytest

from phishguard import config, model, predict, reputation
from phishguard.features import build_feature_frame


@pytest.fixture(scope="module")
def listed_model(tiny_urls, tmp_path_factory):
    """A tiny model trained with a tiny list; the list file sits next to the model."""
    directory = tmp_path_factory.mktemp("listed-model")
    legitimate = sorted(set(tiny_urls.loc[tiny_urls["label"] == 0, "domain"]))
    list_path = directory / "popular_domains_tiny.txt"
    list_path.write_text("".join(f"{domain}\n" for domain in ["wikipedia.org", *legitimate[:60]]), encoding="utf-8", newline="\n")
    popular = reputation.PopularDomains.from_file(list_path, reputation.sha256_file(list_path))
    frame = pd.concat([tiny_urls, build_feature_frame(tiny_urls["url"].tolist(), popular)], axis=1)
    held = frame["domain"].isin(frame["domain"].drop_duplicates().sample(frac=0.25, random_state=0))
    trained = model.fit_final(
        frame[~held].reset_index(drop=True), frame[held].reset_index(drop=True),
        C=1.0, min_df=1, tld_min_frequency=1, calibration="sigmoid", popular=popular,
    )
    metadata = model.save_model(trained, {"note": "tiny model with a list"}, directory)
    return directory, list_path, metadata


def test_the_list_is_recorded_in_the_metadata_and_comes_back_with_the_model(listed_model):
    directory, list_path, metadata = listed_model
    assert metadata["reputation"] == {
        "file": "popular_domains_tiny.txt", "sha256": reputation.sha256_file(list_path), "domains": 61,
    }
    trained, loaded_metadata = model.load_model(directory)
    assert trained.popular.rank("wikipedia.org") == 1 and len(trained.popular) == 61
    assert loaded_metadata["reputation"]["sha256"] == trained.popular.sha256
    assert "popular_main_1k" in loaded_metadata["features"]


def test_a_model_is_refused_when_its_list_was_changed(listed_model, tmp_path):
    directory, list_path, _ = listed_model
    copy = tmp_path / "copy"
    copy.mkdir()
    for path in directory.iterdir():
        (copy / path.name).write_bytes(path.read_bytes())
    (copy / list_path.name).write_text("paypa1.com\n", encoding="utf-8", newline="\n")  # an attacker's list
    with pytest.raises(model.ModelIntegrityError, match="list of widely used domains"):
        model.load_model(copy)


def test_a_model_is_refused_when_its_list_is_missing(listed_model, tmp_path, monkeypatch):
    directory, list_path, _ = listed_model
    copy = tmp_path / "copy"
    copy.mkdir()
    for path in directory.iterdir():
        if path.name != list_path.name:
            (copy / path.name).write_bytes(path.read_bytes())
    monkeypatch.setattr(config, "REFERENCE_DIR", tmp_path / "no-reference-folder")
    with pytest.raises(model.ModelNotFoundError, match="phishguard data"):
        model.load_model(copy)


def test_the_list_is_also_found_in_the_reference_folder(listed_model, tmp_path, monkeypatch):
    directory, list_path, _ = listed_model
    copy, reference = tmp_path / "copy", tmp_path / "reference"
    copy.mkdir()
    reference.mkdir()
    for path in directory.iterdir():
        target = reference if path.name == list_path.name else copy
        (target / path.name).write_bytes(path.read_bytes())
    monkeypatch.setattr(config, "REFERENCE_DIR", reference)
    trained, _ = model.load_model(copy)
    assert trained.popular.rank("wikipedia.org") == 1


def test_a_model_without_a_list_still_loads_and_has_none(tiny_model_dir):
    trained, metadata = model.load_model(tiny_model_dir)
    assert trained.popular is None and "reputation" not in metadata


def test_the_list_is_not_stored_inside_the_model_file(listed_model):
    directory, _, metadata = listed_model
    raw = json.loads((directory / config.METADATA_FILENAME).read_text(encoding="utf-8"))
    assert raw["model_sha256"] == metadata["model_sha256"]
    assert b"wikipedia.org\n" not in (directory / config.MODEL_FILENAME).read_bytes()


def test_prediction_computes_the_features_with_the_list_of_the_model(listed_model, monkeypatch):
    directory, _, _ = listed_model
    predict.clear_model_cache()
    seen = {}
    original = predict.build_feature_frame

    def spy(urls, popular=None):
        seen["popular"] = popular
        return original(urls, popular)

    monkeypatch.setattr(predict, "build_feature_frame", spy)
    result = predict.predict("https://www.wikipedia.org/wiki/Phishing", model_dir=directory)
    assert result.error is None and result.label in ("phishing", "legitimate")
    assert seen["popular"] is not None and seen["popular"].rank("wikipedia.org") == 1
    predict.clear_model_cache()


def test_a_list_made_in_code_cannot_be_saved_with_a_model(tiny_frame, tmp_path):
    held = tiny_frame["domain"].isin(tiny_frame["domain"].drop_duplicates().sample(frac=0.25, random_state=0))
    trained = model.fit_final(
        tiny_frame[~held].reset_index(drop=True), tiny_frame[held].reset_index(drop=True),
        C=1.0, min_df=1, tld_min_frequency=1, calibration="sigmoid", popular=reputation.PopularDomains(["a.com"]),
    )
    with pytest.raises(ValueError, match="file"):
        model.save_model(trained, {}, tmp_path)


def test_the_final_pipeline_can_be_built_on_a_chosen_set_of_numeric_features(tiny_frame):
    from phishguard.features import FEATURE_NAMES, POPULARITY_FEATURES

    without = [name for name in FEATURE_NAMES if name not in POPULARITY_FEATURES]
    pipeline = model.build_pipeline("final", C=1.0, min_df=1, tld_min_frequency=1, numeric_features=without)
    pipeline.fit(tiny_frame, tiny_frame["label"])
    columns = pipeline.named_steps["columns"]
    assert list(next(names for name, _, names in columns.transformers_ if name == "num")) == without
    default = model.build_pipeline("final", C=1.0, min_df=1, tld_min_frequency=1).fit(tiny_frame, tiny_frame["label"])
    default_names = next(names for name, _, names in default.named_steps["columns"].transformers_ if name == "num")
    assert list(default_names) == list(FEATURE_NAMES) and len(default_names) == 50


# --------------------------------------------------------------------------------------------------
# threshold with a guard, as used for model 1.1
# --------------------------------------------------------------------------------------------------
import json  # noqa: E402

import numpy as np  # noqa: E402


def _split(tiny_frame):
    held = tiny_frame["domain"].isin(tiny_frame["domain"].drop_duplicates().sample(frac=0.25, random_state=0))
    return tiny_frame[~held].reset_index(drop=True), tiny_frame[held].reset_index(drop=True)


def test_fit_final_with_a_guard_never_lowers_the_threshold_and_records_what_it_did(tiny_frame):
    train, validation = _split(tiny_frame)
    settings = dict(C=1.0, min_df=1, tld_min_frequency=1, calibration="sigmoid")
    plain = model.fit_final(train, validation, **settings)
    everyone = np.ones(len(validation), dtype=bool)
    guarded = model.fit_final(train, validation, **settings, guard=(everyone, 0.0))
    legitimate = validation["label"].to_numpy() == 0
    assert guarded.threshold >= plain.threshold
    assert (guarded.probabilities(validation)[legitimate] >= guarded.threshold).sum() == 0
    assert guarded.details["guard"] == {
        "rows": int(legitimate.sum()), "max_rate": 0.0, "rate": 0.0, "plain_threshold": plain.threshold,
    }
    assert "guard" not in plain.details
    assert guarded.threshold_low == plain.threshold_low  # the Medium limit is not guarded


def test_the_guard_limit_in_config_is_the_frozen_v10_rate():
    baseline = json.loads(config.BASELINE_V10_PATH.read_text(encoding="utf-8"))
    unranked = baseline["validation"]["popularity"]["legitimate_unranked"]
    assert (config.GUARD_UNRANKED_FLAGGED, config.GUARD_UNRANKED_ROWS) == (unranked["flagged"], unranked["rows"]) == (109, 14202)
