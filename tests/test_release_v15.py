"""Release 1.5 as a record: what its archived model was built from and which source is archived with it.

The tests of the live model are in ``test_release_v16.py``. The live code judges a look-alike by its name since v1.6,
so model 1.5 is only ever run with its own source (``scripts/rollback_check.py``).
"""

from __future__ import annotations

import json
import zipfile

import pytest

from phishguard import config
from phishguard.integrity import sha256_file

ARCHIVE = config.MODELS_DIR / "archive"
MODEL_SHA256 = "ef417742cf752651e0d0648b09cf71f24d19c69a1c4b38ce3cc90a6cba59d2d4"
SOURCE_SHA256 = "d422f79d22c00d0d7b384795f0383ab9c19843390e3961fc55ff3238f8b0dcfc"
RECIPE = "8a55498074d779a0892caf880a0b401986acf0bba0d240939e6ac0f6528412e7"

needs_archive = pytest.mark.skipif(not (ARCHIVE / "phishguard_model_1.5.joblib").is_file(), reason="no archive of release 1.5 here")


@needs_archive
def test_the_model_its_metadata_and_its_source_are_archived_together():
    assert sha256_file(ARCHIVE / "phishguard_model_1.5.joblib") == MODEL_SHA256 and sha256_file(ARCHIVE / "source_1.5.zip") == SOURCE_SHA256
    with zipfile.ZipFile(ARCHIVE / "source_1.5.zip") as packed:
        names, code = set(packed.namelist()), packed.read("src/phishguard/config.py").decode("utf-8")
    assert {"pyproject.toml", "requirements.txt", "src/phishguard/features.py", "src/phishguard/scorecard_v15.py", "scripts/run_all.ps1"} <= names
    assert 'MODEL_VERSION: str = "1.5"' in code and "DISTRUSTED_ENDINGS" not in code  # the code as released
    assert not any("v16" in name for name in names)


@needs_archive
def test_the_archived_metadata_records_what_model_15_was_built_from():
    metadata = json.loads((ARCHIVE / "metadata_1.5.json").read_text(encoding="utf-8"))
    assert metadata["model_version"] == "1.5" and metadata["model_sha256"] == MODEL_SHA256 and metadata["train_rows"] == 266_659
    assert metadata["datasets"]["additions_v15"] == {"rows": 15_000, "sha256": config.ADDITIONS_V15_SHA256} and "additions_v16" not in metadata["datasets"]
    assert (metadata["threshold"], metadata["threshold_low"]) == (pytest.approx(0.8486451247234156), pytest.approx(0.4597317200394881))


@needs_archive
def test_one_recipe_was_scored_on_the_sets_of_15_and_its_model_is_the_one_that_the_baseline_of_16_came_from():
    uses = json.loads((config.REPORTS_DIR / "archive" / "v1.5" / "v15_holdout_uses.json").read_text(encoding="utf-8"))
    baseline = json.loads((config.REPORTS_DIR / "v16_baseline.json").read_text(encoding="utf-8"))
    assert [(use["recipe_sha256"], use["model_sha256"]) for use in uses] == [(RECIPE, MODEL_SHA256)]
    assert baseline["model_sha256"] == MODEL_SHA256
