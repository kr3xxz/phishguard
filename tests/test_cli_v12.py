"""Command line, v1.2: what the build commands run, and in which order."""

from __future__ import annotations

from phishguard import cli


def test_the_data_command_builds_evaluation_data_before_the_training_data_that_must_avoid_it(monkeypatch, build_steps_replaced):
    # The additions of v1.1 are frozen training data that only know the v1.1 hold-out. The v1.2
    # hold-out has to avoid their registered domains, so it is built after them; the long-tail
    # additions of v1.2 avoid both hold-outs and come last.
    from phishguard import additions, data, holdout, longtail

    calls: list[str] = []
    monkeypatch.setattr(data, "prepare", lambda: calls.append("prepare") or {"splits": {}, "sources": []})
    monkeypatch.setattr(holdout, "prepare_holdout", lambda: calls.append("holdout") or {"rows": 1})
    monkeypatch.setattr(holdout, "prepare_holdout_v12", lambda: calls.append("holdout_v12") or {"rows": 2})
    monkeypatch.setattr(additions, "prepare_additions", lambda: calls.append("additions") or {"rows": 3})
    monkeypatch.setattr(longtail, "prepare_additions_v12", lambda: calls.append("additions_v12") or {"rows": 4})
    reported: dict = {}
    monkeypatch.setattr(data, "write_sources_md", lambda records, derived=None: reported.update(derived or {}))
    monkeypatch.setattr(holdout, "prepare_holdout_v13", lambda: calls.append("holdout_v13") or {"rows": 5})  # added by v1.3
    assert cli.main(["data"]) == 0
    # later releases added steps after these five (tests/test_release_code_v16.py has the whole order); their order among themselves is unchanged
    assert calls[:5] == ["prepare", "holdout", "additions", "holdout_v12", "additions_v12"]
    expected = {"holdout": {"rows": 1}, "train_additions": {"rows": 3}, "holdout_v12": {"rows": 2}, "train_additions_v12": {"rows": 4}}
    assert {name: reported[name] for name in expected} == expected


def test_the_train_command_builds_all_the_data_first_when_a_table_is_missing(monkeypatch):
    # v1.0 prepared the splits when train.csv was missing. Model 1.2 is also fitted on two files of
    # additions and takes a threshold limit from the long-tail validation set, so the whole data
    # step has to run, not the first part of it.
    from phishguard import model, predict

    calls: list[str] = []
    missing = ["train_additions_v12.csv"]
    monkeypatch.setattr(model, "missing_training_tables", lambda: list(missing))
    monkeypatch.setattr(cli, "_run_data", lambda args: calls.append("data") or missing.clear() or 0)
    monkeypatch.setattr(model, "train_and_save", lambda: calls.append("train") or {})
    monkeypatch.setattr(predict, "clear_model_cache", lambda: calls.append("cache cleared"))
    assert cli.main(["train"]) == 0
    assert calls == ["data", "train", "cache cleared"]
    calls.clear()
    assert cli.main(["train"]) == 0  # nothing is missing now
    assert calls == ["train", "cache cleared"]
