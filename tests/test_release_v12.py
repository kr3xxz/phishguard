"""The release of v1.2 as a record: the archived model, its code, and the record of its hold-out.

Until v1.3 these tests read the model in ``models/`` and recomputed its recipe from the live feature
tables. v1.3 changed feature values that model 1.2 reads (the hosting list, tenant names, look-alikes
without a brand list), so neither can be done any more: the tests hold what was recorded at release.
Unlike model 1.1, model 1.2 was archived with its source code (decision D-083); that the two together
still give its frozen verdicts is checked by ``scripts/rollback_check.py``, not here.

A rebuilt copy of the project has no archive; the tests that need one are skipped there.
"""

from __future__ import annotations

import json
import zipfile

import pytest

from phishguard import config, scorecard_v12
from phishguard.integrity import sha256_file

ARCHIVE = config.MODELS_DIR / "archive"
MODEL_SHA256 = "7a39565073087466a12567c950891ad1f2afc3061941908be16a15b437232e2f"  # the release of v1.2
RECIPE_SHA256 = "2f54bc2e0ff578dc6f23951a3cb33cedd0c663f4c47e3071125e675fa73df1ff"  # as written at release
SOURCE_SHA256 = "2614d06caa01f2a73e035084746271f6e184069bd5f457169b768ce03ea636e4"
BASELINE_V11 = json.loads(config.BASELINE_V11_PATH.read_text(encoding="utf-8"))
BASELINE_V12 = json.loads(config.BASELINE_V12_PATH.read_text(encoding="utf-8"))

needs_archive = pytest.mark.skipif(
    not (ARCHIVE / "phishguard_model_1.2.joblib").is_file(), reason="a rebuilt copy has no v1.2 model to keep"
)


@needs_archive
def test_the_v12_model_is_kept_in_the_archive_next_to_its_metadata_and_its_code():
    assert sha256_file(ARCHIVE / "phishguard_model_1.2.joblib") == MODEL_SHA256 == BASELINE_V12["model_sha256"]
    metadata = json.loads((ARCHIVE / "metadata_1.2.json").read_text(encoding="utf-8"))
    assert metadata["model_version"] == "1.2" and metadata["model_sha256"] == MODEL_SHA256
    assert sha256_file(ARCHIVE / "source_1.2.zip") == SOURCE_SHA256
    with zipfile.ZipFile(ARCHIVE / "source_1.2.zip") as packed:
        names = set(packed.namelist())
        code = packed.read("src/phishguard/config.py").decode("utf-8")
    assert {"pyproject.toml", "requirements.txt", "src/phishguard/features.py", "src/phishguard/hosting.py",
            "src/phishguard/model.py", "scripts/run_all.ps1"} <= names
    assert 'MODEL_VERSION: str = "1.2"' in code and "USER_CONTENT_TENANT_DOMAINS" not in code  # the code as released


@needs_archive
def test_the_archived_metadata_records_what_model_12_was_built_from():
    metadata = json.loads((ARCHIVE / "metadata_1.2.json").read_text(encoding="utf-8"))
    assert len(metadata["features"]) == 50
    assert metadata["reputation"]["sha256"] == config.REFERENCE_SHA256
    datasets = metadata["datasets"]
    assert datasets["additions"]["rows"] == 1_970 and datasets["additions_v12"]["rows"] == 34_980
    assert datasets["long_tail_validation"] == {"rows": config.HOLDOUT_ROWS, "sha256": config.HOLDOUT_SHA256}
    assert datasets["split_sha256"] == config.V10_SPLIT_SHA256
    assert metadata["train_rows"] == 190_709 + 1_970 + 34_980
    assert 0 < metadata["training_seconds"] < 600  # as measured on the machine that built it


@needs_archive
def test_both_thresholds_of_model_12_kept_every_limit_of_its_rule():
    metadata = json.loads((ARCHIVE / "metadata_1.2.json").read_text(encoding="utf-8"))
    assert metadata["validation"]["operating"]["fpr"] <= config.TARGET_FPR + 1e-12
    assert metadata["validation"]["medium_band"]["fpr"] <= config.MEDIUM_FPR + 1e-12
    assert metadata["guard"]["rate"] <= metadata["guard"]["max_rate"] + 1e-12
    tail = metadata["long_tail_guard"]  # v1.2 read the limit on the hold-out of v1.1 alone
    assert tail["rows"] == 7_568
    assert tail["high"]["max_rate"] == 0.02 and tail["high"]["rate"] <= 0.02 + 1e-12
    assert tail["medium"]["max_rate"] == 0.10 and tail["medium"]["rate"] <= 0.10 + 1e-12
    assert metadata["threshold"] == max(tail["high"]["threshold_alone"], tail["high"]["threshold_without"])
    assert (metadata["threshold"], metadata["threshold_low"]) == (BASELINE_V12["thresholds"]["high"], BASELINE_V12["thresholds"]["medium"])


def test_the_hold_out_of_v12_was_scored_by_one_recipe_and_it_was_the_released_models():
    # One entry means that nothing which fed model 1.2 was changed after its hold-out had been seen.
    # The recipe is compared with the value written at release: v1.3 changed feature values that the
    # model reads, so it can no longer be recomputed from the live tables.
    uses = scorecard_v12.holdout_uses()
    if not uses:
        pytest.skip("this copy has no record of the v1.2 hold-out")
    assert len(uses) == 1 and uses[0]["model_version"] == "1.2"
    assert uses[0]["recipe_sha256"] == RECIPE_SHA256
    assert MODEL_SHA256 in (uses[0]["model_sha256"], *uses[0].get("rebuilt_as", []))


def test_the_v11_model_is_kept_in_the_archive_next_to_its_metadata():
    if not (ARCHIVE / "phishguard_model_1.1.joblib").is_file():
        pytest.skip("a rebuilt copy has no v1.1 model to keep")
    assert sha256_file(ARCHIVE / "phishguard_model_1.1.joblib") == BASELINE_V11["model_sha256"]
    old = json.loads((ARCHIVE / "metadata_1.1.json").read_text(encoding="utf-8"))
    assert old["model_version"] == "1.1" and old["model_sha256"] == BASELINE_V11["model_sha256"]
