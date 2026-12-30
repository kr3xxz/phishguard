"""Release 1.7: the package and the saved model, what they were built from, and the record of set G."""

from __future__ import annotations

import json
import shutil

import numpy as np
import pytest

from phishguard import additions, config, data, known_names, longtail, model, scorecard_v17
from phishguard.integrity import sha256_file

ARCHIVE = config.MODELS_DIR / "archive"


def _saved_version() -> str | None:
    path = config.MODELS_DIR / config.METADATA_FILENAME
    return json.loads(path.read_text(encoding="utf-8")).get("model_version") if path.is_file() else None


needs_real_model = pytest.mark.skipif(
    _saved_version() != config.MODEL_VERSION or not (config.PROCESSED_DIR / "holdout_v17.csv").is_file(),
    reason="run scripts/run_all.ps1 first (no model of this release in models/)",
)


def test_the_package_version_is_the_release_the_model_belongs_to(capsys):
    import tomllib

    import phishguard
    from phishguard import cli

    assert config.MODEL_VERSION == "1.7"
    assert phishguard.__version__ == "1.7.0" and phishguard.__version__.startswith(config.MODEL_VERSION + ".")
    project = tomllib.loads((config.PROJECT_ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    assert project["version"] == phishguard.__version__
    with pytest.raises(SystemExit) as exit_info:
        cli.main(["--version"])
    assert exit_info.value.code == 0 and capsys.readouterr().out.strip() == "phishguard 1.7.0"


@needs_real_model
def test_the_saved_model_is_version_1_7_carries_the_july_names_and_records_what_it_was_built_from():
    trained, metadata = model.load_model(config.MODELS_DIR)
    assert metadata["model_version"] == trained.version == "1.7" and len(metadata["features"]) == 50
    assert metadata["known_names"] == {"file": known_names.FETCHED_FILENAME, "sha256": known_names.FETCHED_SHA256, "names": 1_520_371}
    assert len(trained.known) == 1_520_371 and "kamuhaber.xyz" in trained.known
    assert metadata["reputation"]["sha256"] == config.REFERENCE_SHA256 == trained.popular.sha256
    sign_in, long_tail, datasets = additions.load_additions(), longtail.load_additions_v12(), metadata["datasets"]
    assert datasets["split_sha256"] == config.V10_SPLIT_SHA256 and datasets["additions_v15"] == {"rows": 15_000, "sha256": config.ADDITIONS_V15_SHA256}
    assert metadata["train_rows"] == 190_709 + len(sign_in) + len(long_tail) + 24_000 + 15_000 == 266_659  # the data of 1.6


@needs_real_model
def test_the_weights_vocabulary_and_thresholds_are_those_of_1_6(tmp_path):
    """1.7 changes no weight: the rule of D-146 is the only difference (docs/BRIEF_V1_7.md, section 4)."""
    if not (ARCHIVE / "phishguard_model_1.6.joblib").is_file():
        pytest.skip("no archive of release 1.6 here")
    shutil.copyfile(ARCHIVE / "phishguard_model_1.6.joblib", tmp_path / config.MODEL_FILENAME)
    shutil.copyfile(ARCHIVE / "metadata_1.6.json", tmp_path / config.METADATA_FILENAME)
    old, _ = model.load_model(tmp_path)
    new, _ = model.load_model(config.MODELS_DIR)
    assert old.known is None and new.known is not None
    assert (old.threshold, old.threshold_low, old.calibration) == (new.threshold, new.threshold_low, new.calibration)
    old_fit, new_fit = old.pipeline.steps[-1][1], new.pipeline.steps[-1][1]
    assert np.array_equal(old_fit.coef_, new_fit.coef_) and np.array_equal(old_fit.intercept_, new_fit.intercept_)
    old_columns, new_columns = old.pipeline.steps[0][1], new.pipeline.steps[0][1]
    assert old_columns.get_feature_names_out().tolist() == new_columns.get_feature_names_out().tolist()


@needs_real_model
def test_nothing_the_model_has_seen_shares_a_registered_domain_with_set_g():
    seen = {name.removesuffix(".csv") for name in model.TRAINING_TABLES}
    domains = set().union(*(set(data.load_table(name)["domain"]) for name in seen))
    assert not domains & set(data.load_table("holdout_v17")["domain"])


@needs_real_model
def test_g_was_scored_by_1_6_before_any_model_of_1_7_and_then_by_the_released_recipe_only():
    baseline = json.loads((config.REPORTS_DIR / "v17_baseline.json").read_text(encoding="utf-8"))
    assert baseline["model_version"] == "1.6" and baseline["model_sha256"] == "fd8f0087bee5093e63dcd22b5fbe8376d55c61dfc74bb137a00c6676ae1aaf00"
    uses = scorecard_v17.holdout_uses()
    if not uses:
        pytest.skip("run `phishguard evaluate` first")
    _, metadata = model.load_model(config.MODELS_DIR)
    assert len(uses) == 1, "set G is on the record more than once: something that feeds the model was changed after G had been seen"
    assert uses[0]["model_version"] == "1.7" and metadata["model_sha256"] in (uses[0]["model_sha256"], *uses[0].get("rebuilt_as", []))
    assert uses[0]["recipe_sha256"] == scorecard_v17.recipe_fingerprint()
    assert sha256_file(config.PROCESSED_DIR / "holdout_v17.csv") == baseline["sets"]["G"]["sha256"]
