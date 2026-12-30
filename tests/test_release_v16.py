"""Release 1.6 as a record: its archived model, metadata and source, the limits its thresholds kept, and what its
evaluation sets saw. Since 1.7 the live model is 1.7, so model 1.6 is only ever run with its own source
(``scripts/rollback_check.py``, which puts it back with the verdicts it gave set G of v1.7)."""

from __future__ import annotations

import json

import pytest

from phishguard import config, data, model, scorecard_v16
from phishguard.integrity import sha256_file

ARCHIVE = config.MODELS_DIR / "archive"
MODEL_SHA256 = "fd8f0087bee5093e63dcd22b5fbe8376d55c61dfc74bb137a00c6676ae1aaf00"
METADATA_SHA256 = "c8cfb5076a8d1826cf66670e2ee80712156a95a645a6e7416ac4799bce068edf"
SOURCE_SHA256 = "2bf2f647f7b98907cc0e5df8a76f423f3616369c6fc677359680cf8ff206d8b6"
RECIPE_SHA256 = "699d27a893787211c9e627c8b08cb39695af5a6df9981e89bf5d35b563db5d3d"
needs_archive = pytest.mark.skipif(not (ARCHIVE / "phishguard_model_1.6.joblib").is_file(), reason="no archive of release 1.6 here")


def _metadata() -> dict:
    return json.loads((ARCHIVE / "metadata_1.6.json").read_text(encoding="utf-8"))


@needs_archive
def test_the_archive_holds_the_release_as_it_was_released():
    import zipfile

    assert sha256_file(ARCHIVE / "phishguard_model_1.6.joblib") == MODEL_SHA256 and sha256_file(ARCHIVE / "metadata_1.6.json") == METADATA_SHA256
    assert sha256_file(ARCHIVE / "source_1.6.zip") == SOURCE_SHA256
    with zipfile.ZipFile(ARCHIVE / "source_1.6.zip") as packed:
        code = packed.read("src/phishguard/config.py").decode("utf-8")
    assert 'MODEL_VERSION: str = "1.6"' in code and "KNOWN_V17_CRAWL_ID" not in code  # the code as released, before any work on 1.7
    metadata = _metadata()
    assert metadata["model_version"] == "1.6" and metadata["model_sha256"] == MODEL_SHA256 and "known_names" not in metadata
    assert metadata["reputation"]["sha256"] == config.REFERENCE_SHA256 and metadata["train_rows"] == 266_659
    # since v1.5 domains of MetaMask's list; the additions that were built for v1.6 were dropped (D-139)
    assert metadata["datasets"]["additions_v15"] == {"rows": 15_000, "sha256": config.ADDITIONS_V15_SHA256} and "additions_v16" not in metadata["datasets"]


def test_nothing_the_model_has_seen_shares_a_registered_domain_with_an_evaluation_set():
    seen = {name.removesuffix(".csv") for name in model.TRAINING_TABLES}
    if not all((config.PROCESSED_DIR / f"{name}.csv").is_file() for name in (*seen, "holdout_v16", "distrusted_endings_v16")):
        pytest.skip("run `phishguard data` first")
    domains = set().union(*(set(data.load_table(name)["domain"]) for name in seen))
    for name, digest in (("holdout_v14", config.HOLDOUT_V14_SHA256), ("holdout_v14_december", config.HOLDOUT_DECEMBER_SHA256),
                         ("holdout_v15", config.HOLDOUT_V15_SHA256), ("metamask_december_v15", config.METAMASK_DECEMBER_V15_SHA256),
                         ("holdout_v16", config.HOLDOUT_V16_SHA256), ("distrusted_endings_v16", config.DISTRUSTED_SITES_V16_SHA256)):
        assert sha256_file(config.PROCESSED_DIR / f"{name}.csv") == digest
        assert not domains & set(data.load_table(name)["domain"]), name


@needs_archive
def test_both_thresholds_of_1_6_kept_every_limit_of_the_rule():
    metadata = _metadata()
    assert metadata["validation"]["operating"]["fpr"] <= config.TARGET_FPR + 1e-12 and metadata["validation"]["medium_band"]["fpr"] <= config.MEDIUM_FPR + 1e-12
    assert metadata["guard"]["max_rate"] == pytest.approx(config.GUARD_UNRANKED_FLAGGED / config.GUARD_UNRANKED_ROWS) and metadata["guard"]["rate"] <= metadata["guard"]["max_rate"] + 1e-12
    tail = metadata["long_tail_guard"]
    assert tail["rows"] == 7_568 + 6_291
    assert tail["high"]["max_rate"] == config.LONG_TAIL_FPR == 0.015 and tail["high"]["rate"] <= 0.015 + 1e-12
    assert tail["medium"]["max_rate"] == config.LONG_TAIL_MEDIUM_FPR == 0.10 and tail["medium"]["rate"] <= 0.10 + 1e-12
    assert metadata["threshold"] == max(tail["high"]["threshold_alone"], tail["high"]["threshold_without"])
    assert metadata["threshold_low"] == max(tail["medium"]["threshold_alone"], tail["medium"]["threshold_without"]) <= metadata["threshold"]
    assert set(tail["high"]["months"]) == {"2026-08", "2026-09"}  # on record; they limit nothing (amendment 2 of the brief)


@needs_archive
def test_the_calibration_of_1_6_followed_the_rule_and_training_stayed_inside_ten_minutes():
    from phishguard.calibration_v14 import calibration_decision

    metadata = _metadata()
    assert metadata["calibration"] == calibration_decision(metadata["calibration_table"])["decision"] == "sigmoid"
    assert 0 < metadata["training_seconds"] < 600  # as measured on the machine that built the model


#: The first model that was trained as 1.6 learned a shortcut from its additions and was not released (decision D-139).
REJECTED = {"model_sha256": "ea6935959d0d15a295ebc9f3d32078b9dd2436b8e4464b391841ca9682cb44c7", "recipe_sha256": "4820bff460a07e28950adbe2ddc049db4e568e3b2bda8609577ba840f8bef706"}


def test_the_evaluation_sets_of_1_6_were_scored_by_the_rejected_recipe_and_the_released_one_only():
    """Nothing was tuned on these sets. The released recipe was not: its tables are those of 1.5, whose scores on the
    sets were stored before any model of 1.6 existed, and it was named before the trials that followed the rejection."""
    uses = scorecard_v16.holdout_uses()
    if not uses:
        pytest.skip("run `phishguard evaluate` first")
    *before, last = uses  # a rebuilt copy has the last entry only
    assert [{key: use[key] for key in REJECTED} for use in before] in ([], [REJECTED]), "another recipe is on the record"
    assert last["model_version"] == "1.6" and MODEL_SHA256 in (last["model_sha256"], *last.get("rebuilt_as", [])) and last["recipe_sha256"] == RECIPE_SHA256
    assert data.TRAINING_ADDITIONS == data.TRAINING_ADDITIONS_V15
