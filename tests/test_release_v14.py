"""Release 1.4 as a record: what its archived model was built from and which source is archived with it.

The tests of the live model are in ``test_release_v15.py``. The live code reads some hosts differently since v1.5,
so model 1.4 is only ever run with its own source (``scripts/rollback_check.py``).
"""

from __future__ import annotations

import json
import zipfile

import pytest

from phishguard import config
from phishguard.integrity import sha256_file

ARCHIVE = config.MODELS_DIR / "archive"
MODEL_SHA256 = "9213f87df4fd6b1fe72c02ada228930b48a3aeeb5c68fbe58316dfd8edd49741"
SOURCE_SHA256 = "758c0a05f2c6032bf4a84295805d875f00751c643a9f51ffd6cd9b6db2aca770"
RECIPE = "3bceb3c586437d21de62d02056149b6456296d0909cfa50e3a3976bae6680382"

needs_archive = pytest.mark.skipif(not (ARCHIVE / "phishguard_model_1.4.joblib").is_file(), reason="no archive of release 1.4 here")


@needs_archive
def test_the_model_its_metadata_and_its_source_are_archived_together():
    assert sha256_file(ARCHIVE / "phishguard_model_1.4.joblib") == MODEL_SHA256 and sha256_file(ARCHIVE / "source_1.4.zip") == SOURCE_SHA256
    with zipfile.ZipFile(ARCHIVE / "source_1.4.zip") as packed:
        names, code = set(packed.namelist()), packed.read("src/phishguard/config.py").decode("utf-8")
    assert {"pyproject.toml", "requirements.txt", "src/phishguard/features.py", "src/phishguard/scorecard_v14.py", "scripts/run_all.ps1"} <= names
    assert 'MODEL_VERSION: str = "1.4"' in code and "SOLD_ENDINGS" not in code  # the code as released
    assert not any("v15" in name for name in names)


@needs_archive
def test_the_archived_metadata_records_what_model_14_was_built_from():
    metadata = json.loads((ARCHIVE / "metadata_1.4.json").read_text(encoding="utf-8"))
    assert metadata["model_version"] == "1.4" and metadata["model_sha256"] == MODEL_SHA256 and metadata["train_rows"] == 251_659
    assert metadata["datasets"]["spent_holdouts"]["sha256"] == {"holdout.csv": config.HOLDOUT_SHA256, "holdout_v12.csv": config.HOLDOUT_V12_SHA256}
    assert (metadata["threshold"], metadata["threshold_low"]) == (pytest.approx(0.840333172690138), pytest.approx(0.4535, abs=1e-4))


@needs_archive
def test_one_recipe_was_scored_on_the_sets_of_14_and_it_is_the_one_that_the_baseline_of_15_came_from():
    uses = json.loads((config.REPORTS_DIR / "archive" / "v1.4" / "v14_holdout_uses.json").read_text(encoding="utf-8"))
    baseline = json.loads((config.REPORTS_DIR / "v15_baseline.json").read_text(encoding="utf-8"))
    assert [use["recipe_sha256"] for use in uses] == [RECIPE] == [baseline["recipe_sha256"]]
    assert baseline["model_sha256"] == MODEL_SHA256 and baseline["model_version"] == "1.4"
