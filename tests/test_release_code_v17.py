"""The release code of v1.7: the build order, the table of set G and what SOURCES.md says about the new material."""

from __future__ import annotations

import pytest

from phishguard import cli, data, evaluate, holdout_v16, holdout_v17, known_names, model, scorecard_v16, scorecard_v17


def test_the_data_command_builds_g_after_every_other_table(monkeypatch, build_steps_replaced):
    calls: list[str] = []
    monkeypatch.setattr(holdout_v16, "prepare_holdout_v16", lambda: calls.append("holdout_v16") or {"rows": 1})
    monkeypatch.setattr(holdout_v17, "prepare_holdout_v17", lambda: calls.append("holdout_v17") or {"rows": 1})
    written: dict = {}
    monkeypatch.setattr(data, "write_sources_md", lambda records, derived: written.update(derived))
    assert cli.main(["data"]) == 0
    assert calls == ["holdout_v16", "holdout_v17"] and "holdout_v17" in written


def test_g_can_be_loaded_with_its_features_and_is_no_training_table():
    assert "holdout_v17" in data.FEATURE_TABLES and f"{holdout_v17.FILENAME}" not in model.TRAINING_TABLES


def test_sources_name_the_july_names_and_the_material_of_g_with_their_pins(tmp_path):
    report = {"rows": 9, "sha256": "a" * 64, "parts": {"endings": 2, "pages": 3, "phishing": 4}, "phishing_listed_from": "2026-12-01",
              "under_the_143_endings": {"phishing": 3, "pages": 1, "endings": 2}}
    target = tmp_path / "SOURCES.md"
    records = [data.DownloadRecord(key=source.key, url=source.url, filename=source.filename, size_bytes=1, sha256=source.sha256 or "", downloaded_at="2026-12-22", skipped=True)
               for source in data.SOURCES]
    data.write_sources_md(records, target, derived={"holdout_v17": report})
    text = target.read_text(encoding="utf-8")
    for needle in (known_names.FETCHED_FILENAME, known_names.FETCHED_SHA256, holdout_v17.PAGES_FILE, holdout_v17.SITES_FILE, "holdout_v17.csv", "a" * 64, "CC-MAIN-2026-30"):
        assert needle in text, needle


def test_the_release_step_is_the_scorecard_of_v17(monkeypatch):
    calls: list[str] = []
    monkeypatch.setattr(evaluate, "run_baselines", lambda: calls.append("baselines"))
    monkeypatch.setattr(evaluate, "evaluate_model", lambda name: calls.append(name))
    for module, label in ((scorecard_v16, "v16"), (scorecard_v17, "v17")):
        monkeypatch.setattr(module, "run_release", lambda label=label: calls.append(f"release {label}"))
        monkeypatch.setattr(module, "write_limit_options", lambda label=label: calls.append(f"limit {label}"))
    cli.main(["evaluate"])
    assert calls == ["baselines", "test", "limit v17", "release v17"]  # 1.6 ran its own scorecard in the same places


def test_the_help_text_names_the_release_that_the_scorecard_belongs_to(capsys):
    with pytest.raises(SystemExit):
        cli.main(["evaluate", "--help"])
    text = " ".join(capsys.readouterr().out.split())
    assert "the v1.7 scorecard" in text and "v1.6 scorecard" not in text
