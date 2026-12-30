"""The release code of v1.6: the build order, the evaluate command and the parts that its tables play."""

from __future__ import annotations

import pytest

from phishguard import additions, additions_v15, additions_v16, cli, config, data, evaluate, holdout, holdout_december, holdout_v14, holdout_v15, holdout_v16, longtail, model, months, scorecard_v15, scorecard_v16

EVALUATION = {"holdout_v16", "distrusted_endings_v16", "lure_names_v16"}


def test_the_data_command_builds_the_v16_sets_last_and_not_the_additions_that_were_dropped(monkeypatch, build_steps_replaced):
    calls: list[str] = []
    monkeypatch.setattr(data, "prepare", lambda: {"splits": {}, "sources": []})
    for module, name in ((holdout, "prepare_holdout"), (additions, "prepare_additions"), (holdout, "prepare_holdout_v12"), (longtail, "prepare_additions_v12"),
                         (holdout, "prepare_holdout_v13"), (holdout_december, "prepare_holdout_december"), (months, "prepare_longtail_august"),
                         (holdout_v15, "prepare_holdout_v15"), (additions_v15, "prepare_additions_v15"), (holdout_v16, "prepare_holdout_v16"), (additions_v16, "prepare_additions_v16")):
        monkeypatch.setattr(module, name, lambda name=name: calls.append(name) or {"rows": 1})
    monkeypatch.setattr(holdout_v14, "prepare_holdout_v14", lambda **options: calls.append("prepare_holdout_v14") or {"rows": 1})
    written = {}
    monkeypatch.setattr(data, "write_sources_md", lambda records, derived: written.update(derived))
    assert cli.main(["data"]) == 0
    assert calls == ["prepare_holdout", "prepare_additions", "prepare_holdout_v12", "prepare_additions_v12", "prepare_holdout_v13", "prepare_holdout_v14", "prepare_holdout_december",
                     "prepare_longtail_august", "prepare_holdout_v15", "prepare_additions_v15", "prepare_holdout_v16"]
    assert "holdout_v16" in written and "train_additions_v16" not in written


def test_every_table_of_v16_is_pinned():
    for digest in (config.HOLDOUT_V16_SHA256, config.DISTRUSTED_SITES_V16_SHA256, config.LURE_NAMES_V16_SHA256, config.ADDITIONS_V16_SHA256, *config.BUNDLED_FILES_V16.values()):
        assert len(digest) == 64 and set(digest) <= set("0123456789abcdef")


@pytest.mark.parametrize("name", ["holdout_v16", "distrusted_endings_v16"])
def test_an_evaluation_set_shares_no_domain_with_what_the_model_is_fitted_on(name):
    if not (config.PROCESSED_DIR / f"{name}.csv").is_file():
        pytest.skip("run `phishguard data` first")
    judged = set(data.load_table(name)["domain"])
    for table in (path.removesuffix(".csv") for path in model.TRAINING_TABLES):
        assert not judged & set(data.load_table(table)["domain"]), table


def test_no_evaluation_set_of_any_release_is_among_the_training_tables():
    everything = {name.removesuffix(".csv") for name in model.TRAINING_TABLES}
    assert not everything & (EVALUATION | {"test", "holdout_v14", "holdout_v14_december", "holdout_v15", "sold_endings_v15", "metamask_december_v15"})
