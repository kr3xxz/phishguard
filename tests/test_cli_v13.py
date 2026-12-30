"""Command line, v1.3: what the build commands run, and in which order."""

from __future__ import annotations

from phishguard import cli


def test_the_data_command_builds_the_hold_out_of_v13_after_every_table_that_it_has_to_avoid(monkeypatch, build_steps_replaced):
    # The hold-out of v1.3 shares no registered domain with any other table, so it is built after
    # the splits, both earlier hold-outs and both sets of training additions that existed before it.
    from phishguard import additions, data, holdout, longtail

    calls: list[str] = []
    monkeypatch.setattr(data, "prepare", lambda: calls.append("prepare") or {"splits": {}, "sources": []})
    monkeypatch.setattr(holdout, "prepare_holdout", lambda: calls.append("holdout") or {"rows": 1})
    monkeypatch.setattr(holdout, "prepare_holdout_v12", lambda: calls.append("holdout_v12") or {"rows": 2})
    monkeypatch.setattr(holdout, "prepare_holdout_v13", lambda: calls.append("holdout_v13") or {"rows": 5})
    monkeypatch.setattr(additions, "prepare_additions", lambda: calls.append("additions") or {"rows": 3})
    monkeypatch.setattr(longtail, "prepare_additions_v12", lambda: calls.append("additions_v12") or {"rows": 4})
    reported: dict = {}
    monkeypatch.setattr(data, "write_sources_md", lambda records, derived=None: reported.update(derived or {}))
    assert cli.main(["data"]) == 0
    assert calls[:6] == ["prepare", "holdout", "additions", "holdout_v12", "additions_v12", "holdout_v13"]
    assert reported["holdout_v13"] == {"rows": 5}
