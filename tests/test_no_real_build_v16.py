"""No test builds into the real folders (v1.6).

Three tests of earlier releases run ``phishguard data`` with its steps replaced. They did not know the step that
v1.6 added, so every run of the suite rebuilt three real tables while other tests were reading them.
"""

from __future__ import annotations

import pytest

from phishguard import additions, additions_v15, cli, data, holdout, holdout_december, holdout_v14, holdout_v15, holdout_v16, longtail, months


def test_a_build_step_without_a_folder_of_its_own_is_stopped():
    with pytest.raises(AssertionError, match="prepare_holdout_v16.*real tables"):
        holdout_v16.prepare_holdout_v16()


def test_a_data_command_with_one_step_that_nobody_replaced_is_stopped(monkeypatch):
    monkeypatch.setattr(data, "prepare", lambda: {"splits": {}, "sources": []})
    for module, name in ((holdout, "prepare_holdout"), (additions, "prepare_additions"), (holdout, "prepare_holdout_v12"), (longtail, "prepare_additions_v12"),
                         (holdout, "prepare_holdout_v13"), (holdout_v14, "prepare_holdout_v14"), (holdout_december, "prepare_holdout_december"), (months, "prepare_longtail_august"),
                         (holdout_v15, "prepare_holdout_v15"), (additions_v15, "prepare_additions_v15")):
        monkeypatch.setattr(module, name, lambda **options: {"rows": 0})
    monkeypatch.setattr(data, "write_sources_md", lambda records, derived: pytest.fail("the command went on"))
    with pytest.raises(AssertionError, match="prepare_holdout_v16.*real tables"):
        cli.main(["data"])
