"""Release 1.2 can still be run as it was released (v1.3 brief, Definition of Done, point 9).

The live code of v1.3 reads some hosts differently from the code that model 1.2 was trained with, so
model 1.2 is archived together with its source (decision D-083). ``scripts/rollback_check.py`` unpacks
that source, loads the archived model with it in a process of its own and scores the rows of the
fresh hold-out of v1.3; every verdict must be the one that was frozen while 1.2 was the live release.

A rebuilt copy of the project has no archive; the test is skipped there.
"""

from __future__ import annotations

import importlib.util
import shutil

import pytest

from phishguard import config

ARCHIVE = config.MODELS_DIR / "archive"
NEEDED = [ARCHIVE / "source_1.2.zip", ARCHIVE / "phishguard_model_1.2.joblib", ARCHIVE / "metadata_1.2.json",
          config.PROCESSED_DIR / "holdout_v13.csv", config.REFERENCE_PATH]


def _script():
    spec = importlib.util.spec_from_file_location("rollback_check", config.PROJECT_ROOT / "scripts" / "rollback_check.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.skipif(not all(path.is_file() for path in NEEDED), reason="no archive of release 1.2 here, or no data")
def test_release_12_runs_from_the_archive_and_reproduces_every_frozen_verdict():
    script = _script()
    lines: list[str] = []
    report = script.run(log=lines.append)
    assert report["reproduced"] is True
    assert (report["code_version"], report["model_version"], report["package_version"]) == ("1.2", "1.2", "1.2.0")
    assert report["rows"] == report["rows_scored"] == report["same_level"] == config.HOLDOUT_V13_ROWS
    assert report["largest_difference"] < 1e-9
    assert len(lines) == 1 and "12,000 of 12,000 frozen verdicts reproduced" in lines[0]
    assert not script.WORK_DIR.exists()  # the unpacked copy is removed again


@pytest.mark.skipif(not (ARCHIVE / "source_1.3.zip").is_file() or not (config.PROCESSED_DIR / "holdout_v14_december.csv").is_file(), reason="no archive of release 1.3 here, or no data")
def test_release_13_runs_from_the_archive_and_reproduces_every_frozen_verdict():
    script = _script()
    script.use("1.3")  # added by v1.4: the verdicts frozen on the December set before any v1.4 model existed
    report = script.run(log=lambda line: None)
    assert report["reproduced"] is True and (report["code_version"], report["model_version"], report["package_version"]) == ("1.3", "1.3", "1.3.2")
    assert report["rows"] == report["same_level"] == 7_708 and not script.WORK_DIR.exists()


@pytest.mark.skipif(not (ARCHIVE / "source_1.4.zip").is_file() or not (config.PROCESSED_DIR / "holdout_v15.csv").is_file(), reason="no archive of release 1.4 here, or no data")
def test_release_14_runs_from_the_archive_and_reproduces_every_frozen_verdict():
    script = _script()
    script.use("1.4")  # added by v1.5: the verdicts frozen on set E before any v1.5 model existed
    report = script.run(log=lambda line: None)
    assert report["reproduced"] is True and (report["code_version"], report["model_version"], report["package_version"]) == ("1.4", "1.4", "1.4.0")
    assert report["rows"] == report["same_level"] == 10_723 and not script.WORK_DIR.exists()


@pytest.mark.skipif(not (ARCHIVE / "source_1.5.zip").is_file() or not (config.PROCESSED_DIR / "holdout_v16.csv").is_file(), reason="no archive of release 1.5 here, or no data")
def test_release_15_runs_from_the_archive_and_reproduces_every_frozen_verdict():
    script = _script()
    script.use("1.5")  # added by v1.6: the verdicts frozen on F, N and L; only L holds look-alikes, whose lowest level is a rule of 1.5
    report = script.run(log=lambda line: None)
    assert report["reproduced"] is True and (report["code_version"], report["model_version"], report["package_version"]) == ("1.5", "1.5", "1.5.0")
    assert report["rows"] == report["same_level"] == 10_723 + 6_331 + 1_500 and not script.WORK_DIR.exists()


@pytest.mark.skipif(not (ARCHIVE / "source_1.6.zip").is_file() or not (config.PROCESSED_DIR / "holdout_v17.csv").is_file(), reason="no archive of release 1.6 here, or no data")
def test_release_16_runs_from_the_archive_and_reproduces_every_frozen_verdict():
    script = _script()
    script.use("1.6")  # added by v1.7: the verdicts frozen on set G before any v1.7 model existed
    report = script.run(log=lambda line: None)
    assert report["reproduced"] is True and (report["code_version"], report["model_version"], report["package_version"]) == ("1.6", "1.6", "1.6.0")
    assert report["rows"] == report["same_level"] == 13_331 and not script.WORK_DIR.exists()


@pytest.mark.skipif(not (ARCHIVE / "source_1.7.zip").is_file(), reason="no archive of release 1.7 here")
def test_the_unpacked_release_17_gets_its_list_of_names_and_a_changed_list_is_refused(tmp_path, monkeypatch):
    from phishguard import known_names
    from phishguard.integrity import sha256_file

    script = _script()
    script.use("1.7")  # added by v1.8: model 1.7 needs the names that the July crawl fetched (metadata.json: known_names)
    root = script.unpack()
    try:
        assert sha256_file(root / "models" / known_names.FETCHED_FILENAME) == known_names.FETCHED_SHA256
    finally:
        shutil.rmtree(root, ignore_errors=True)
    changed = tmp_path / "bundled"
    changed.mkdir()
    (changed / known_names.FETCHED_FILENAME).write_bytes(b"not the list")
    monkeypatch.setattr(script.config, "BUNDLED_DIR", changed)
    with pytest.raises(ValueError, match="names"):
        script.unpack()
    assert not script.WORK_DIR.exists()


@pytest.mark.skipif(not (ARCHIVE / "source_1.7.zip").is_file() or not (config.PROCESSED_DIR / "holdout_v17.csv").is_file(), reason="no archive of release 1.7 here, or no data")
def test_release_17_runs_from_the_archive_and_reproduces_every_frozen_verdict():
    script = _script()
    script.use("1.7")  # added by v1.8: the verdicts of 1.7 on set G, scored from its archive
    report = script.run(log=lambda line: None)
    assert report["reproduced"] is True and (report["code_version"], report["model_version"], report["package_version"]) == ("1.7", "1.7", "1.7.0")
    assert report["rows"] == report["same_level"] == 13_331 and not script.WORK_DIR.exists()


@pytest.mark.skipif(not (ARCHIVE / "source_1.5.zip").is_file() or not (config.PROCESSED_DIR / "holdout_v16.csv").is_file(), reason="no archive of release 1.5 here, or no data")
def test_what_the_scorecard_of_16_says_about_15_on_spent_sets_is_what_its_archive_says(tmp_path, monkeypatch):
    """In this file because the archive is unpacked into one folder for each release."""
    import json

    import pandas as pd

    from phishguard import scorecard_v16

    monkeypatch.syspath_prepend(str(config.PROJECT_ROOT / "scripts"))
    import score_baseline_v16

    files = {"MetaMask": "metamask_december_v15.csv", "links": "holdout_v14_december.csv", "sold": "sold_endings_v15.csv"}
    score_baseline_v16.score_archived("1.5", {name: config.PROCESSED_DIR / file for name, file in files.items()}, tmp_path / "scores.csv")
    scores = pd.read_csv(tmp_path / "scores.csv")
    frozen_half = pd.read_csv(config.PROCESSED_DIR / files["sold"])["half"].eq("frozen").to_numpy()
    for name, wanted in scorecard_v16.SPENT_OF_1_5.items():
        rows = scores[scores["set"] == name].reset_index(drop=True)
        rows = rows[frozen_half & (rows["label"] == 0)] if name == "sold" else rows[rows["label"] == 1]
        assert (int((rows["risk_level"] == "High").sum()), len(rows)) == wanted, name
    metadata = json.loads((ARCHIVE / "metadata_1.5.json").read_text(encoding="utf-8"))
    assert metadata["validation"]["operating"]["recall"] == pytest.approx(scorecard_v16.VALIDATION_RECALL_OF_1_5, abs=1e-12)


def test_without_an_archive_the_check_says_so_and_does_not_fail_the_build(monkeypatch, tmp_path, capsys):
    script = _script()
    monkeypatch.setattr(script, "ARCHIVE", tmp_path)
    assert script.main() == 2
    assert "no archive of release 1.2 here" in capsys.readouterr().out
