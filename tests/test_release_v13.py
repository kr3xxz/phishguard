"""Release 1.3 as a record: what its archived model was built from.

The tests of the live model are in ``test_release_v15.py``.
"""

from __future__ import annotations

import json
import shutil

import pytest

from phishguard import config, model

ARCHIVE = config.MODELS_DIR / "archive"
MODEL_SHA256 = "459f814752cf091a0144d91423b4ae9de659adadfed6273d45e676ca2f0e1c7c"
RECIPE = "c9618295120c9a4e1ed1a7545e7d2def16c0274da8160b78f44ade40071986b2"

needs_archive = pytest.mark.skipif(not (ARCHIVE / "phishguard_model_1.3.joblib").is_file() or not (config.PROCESSED_DIR / "holdout_v12.csv").is_file(), reason="no archive of release 1.3 here")


@pytest.fixture(scope="module")
def archived(tmp_path_factory):
    folder = tmp_path_factory.mktemp("model-1.3")
    shutil.copyfile(ARCHIVE / "phishguard_model_1.3.joblib", folder / config.MODEL_FILENAME)
    shutil.copyfile(ARCHIVE / "metadata_1.3.json", folder / config.METADATA_FILENAME)
    shutil.copyfile(config.REFERENCE_PATH, folder / config.REFERENCE_PATH.name)
    return folder


@needs_archive
def test_the_archived_model_is_the_released_one_and_was_built_without_the_spent_hold_outs(archived):
    trained, metadata = model.load_model(archived)  # verifies the file against its metadata
    assert metadata["model_sha256"] == MODEL_SHA256 and trained.version == "1.3" and metadata["train_rows"] == 227_659
    assert metadata["datasets"]["long_tail_validation"]["sha256"] == {"holdout.csv": config.HOLDOUT_SHA256, "holdout_v12.csv": config.HOLDOUT_V12_SHA256}
    tail = metadata["long_tail_guard"]
    assert tail["rows"] == 2 * 7_568 and tail["high"]["max_rate"] == 0.015 and (trained.threshold, trained.threshold_low) == (pytest.approx(0.825843300627136), pytest.approx(0.45389485044024147))


@needs_archive
def test_one_recipe_was_scored_on_the_hold_out_of_13():
    # Until v1.4 the live code could still compute this recipe. v1.5 reads names under sold endings and wallet names
    # differently (D-117, D-118), so the feature values are others; model 1.3 runs with its archived source.
    uses = json.loads((config.REPORTS_DIR / "archive" / "v1.3" / "v13_holdout_uses.json").read_text(encoding="utf-8"))
    assert [use["recipe_sha256"] for use in uses] == [RECIPE]
