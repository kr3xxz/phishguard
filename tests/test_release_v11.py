"""The model of v1.1 as it was released: what it was built from and what it was judged on.

Since v1.2 these tests read the model from ``models/archive/`` (two tests used to read ``models/``,
where the next release now sits) and hold the hold-out record of v1.1 as it was written at release.
They need the real data and the archived model; they are skipped in a checkout that has neither.
"""

from __future__ import annotations

import json
import shutil

import pytest

from phishguard import additions, config, model
from phishguard.integrity import sha256_file

ARCHIVE = config.MODELS_DIR / "archive"
needs_real_model = pytest.mark.skipif(
    not (ARCHIVE / "phishguard_model_1.1.joblib").is_file()
    or not (config.PROCESSED_DIR / additions.ADDITIONS_FILENAME).is_file(),
    reason="needs the archived v1.1 model and the prepared data",
)
BASELINE = json.loads(config.BASELINE_V10_PATH.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def v11_dir(tmp_path_factory):
    """The archived v1.1 model under the file names that the loader expects."""
    folder = tmp_path_factory.mktemp("model-1.1")
    shutil.copyfile(ARCHIVE / "phishguard_model_1.1.joblib", folder / config.MODEL_FILENAME)
    shutil.copyfile(ARCHIVE / "metadata_1.1.json", folder / config.METADATA_FILENAME)
    return folder


@needs_real_model
def test_the_archived_model_is_version_1_1_and_records_what_it_was_built_from(v11_dir):
    trained, metadata = model.load_model(v11_dir)
    assert metadata["model_version"] == trained.version == "1.1"
    assert len(metadata["features"]) == 50 and "popular_main_1k" in metadata["features"]
    assert not [name for name in metadata["features"] if name.startswith("popular_sub_")]  # D-059: no credit for other subdomains
    assert metadata["reputation"]["sha256"] == config.REFERENCE_SHA256 == trained.popular.sha256
    extra = additions.load_additions()
    assert metadata["datasets"]["additions"] == {
        "rows": len(extra), "sha256": sha256_file(config.PROCESSED_DIR / additions.ADDITIONS_FILENAME),
    }
    assert metadata["train_rows"] == 190_709 + len(extra)
    assert metadata["datasets"]["split_sha256"] == config.V10_SPLIT_SHA256
    assert metadata["guard"]["max_rate"] == pytest.approx(config.GUARD_UNRANKED_FLAGGED / config.GUARD_UNRANKED_ROWS)
    assert metadata["guard"]["rate"] <= metadata["guard"]["max_rate"] + 1e-12
    assert metadata["validation"]["operating"]["fpr"] <= config.TARGET_FPR + 1e-12


@needs_real_model
def test_the_v11_hold_out_was_scored_by_one_recipe_and_it_is_the_archived_models(v11_dir):
    # D-061: one entry means that nothing which fed model 1.1 was changed after its hold-out was seen.
    # The record is kept by recipe (data, list, settings), so a rebuild on other hardware whose file
    # has other bytes is listed under `rebuilt_as` and does not count as a second use.
    # v1.2 uses that hold-out as validation data (D-068) and has a hold-out and a record of its own.
    #
    # Until Phase C of v1.2 this test recomputed the recipe of v1.1 from the training split and the
    # sign-in additions and compared it with the record; it passed, which showed that nothing model
    # 1.1 reads had changed. Phase C then changed feature values on purpose: a Blogspot country blog
    # is user content and is read under blogspot.com, and a name in another alphabet is counted as
    # it is written. The recipe of v1.1 can no longer be recomputed from today's feature code, so the
    # test holds the record itself: one entry, the archived model, the recipe as recorded at release.
    # (What model 1.1 said about every row of the new hold-out was frozen before that change:
    # tests/test_baseline_scores_v12.py.)
    from phishguard import scorecard

    uses = scorecard.holdout_uses()
    if not uses:
        pytest.skip("the hold-out record of v1.1 is not in reports/")
    _, metadata = model.load_model(v11_dir)
    assert len(uses) == 1, (
        "a second recipe is on the hold-out record of v1.1: something that feeds a model was scored on that "
        "hold-out through the v1.1 scorecard after it had been seen (decision D-061)"
    )
    assert uses[0]["model_version"] == "1.1"
    assert metadata["model_sha256"] in (uses[0]["model_sha256"], *uses[0].get("rebuilt_as", []))
    assert uses[0].get("recipe_sha256") == "e2a221fc72310e1dfeaba8e06a6d7c98a04d6f9a26b33ca9bc2814dabfeea03c"


# (The test of the package version moved to tests/test_release_v12.py with the release.)


def test_the_v10_model_is_kept_in_the_archive_next_to_its_metadata():
    archive = config.MODELS_DIR / "archive"
    if not (archive / "phishguard_model_1.0.joblib").is_file():
        pytest.skip("a rebuilt copy has no v1.0 model to keep")
    assert sha256_file(archive / "phishguard_model_1.0.joblib") == BASELINE["model_sha256"]
    old = json.loads((archive / "metadata_1.0.json").read_text(encoding="utf-8"))
    assert old["model_version"] == "1.0" and old["model_sha256"] == BASELINE["model_sha256"]
