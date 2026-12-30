"""The release code of v1.4: the build order, the table of the limit, SOURCES.md."""

from __future__ import annotations

import numpy as np
import pytest

from phishguard import additions, additions_v15, cli, config, data, holdout, holdout_december, holdout_v14, holdout_v15, longtail, months, scorecard_v14


def test_the_data_command_builds_the_v14_tables_last_and_in_the_order_of_their_exclusions(monkeypatch, build_steps_replaced):
    calls: list[str] = []
    monkeypatch.setattr(data, "prepare", lambda: calls.append("prepare") or {"splits": {}, "sources": []})
    for module, name in ((holdout, "prepare_holdout"), (additions, "prepare_additions"), (holdout, "prepare_holdout_v12"), (longtail, "prepare_additions_v12"),
                         (holdout, "prepare_holdout_v13"), (holdout_december, "prepare_holdout_december"), (months, "prepare_longtail_august")):
        monkeypatch.setattr(module, name, lambda name=name: calls.append(name) or {"rows": 1})
    monkeypatch.setattr(holdout_v14, "prepare_holdout_v14", lambda **options: calls.append(("prepare_holdout_v14", options)) or {"rows": 1})
    for module, name in ((holdout_v15, "prepare_holdout_v15"), (additions_v15, "prepare_additions_v15")):  # added by v1.5; test_release_code_v16.py has the whole order
        monkeypatch.setattr(module, name, lambda name=name: calls.append(name) or {"rows": 1})
    written = {}
    monkeypatch.setattr(data, "write_sources_md", lambda records, derived: written.update(derived))
    assert cli.main(["data"]) == 0
    assert calls[-2:] == ["prepare_holdout_v15", "prepare_additions_v15"]
    assert calls[-5:-2] == [("prepare_holdout_v14", {"expected_sha256": config.HOLDOUT_V14_SHA256}), "prepare_holdout_december", "prepare_longtail_august"]
    assert {"holdout_v14", "holdout_v14_december", "longtail_august"} <= set(written)


def test_a_missing_table_is_rebuilt_only_against_a_pinned_hash(tmp_path):
    report = tmp_path / holdout_v14.HOLDOUT_V14_REPORT
    report.write_text('{"sha256": "' + "a" * 64 + '"}', encoding="utf-8")
    table = tmp_path / holdout_v14.HOLDOUT_V14_FILENAME
    # a fresh copy of the project has the report and not the table: the pinned hash makes a rebuild safe
    assert holdout_v14._frozen_report(table, report, "a" * 64) is None
    with pytest.raises(data.HashMismatchError, match="is missing"):
        holdout_v14._frozen_report(table, report, None)
    assert len(config.HOLDOUT_V14_SHA256) == 64


def test_the_v14_scorecard_refuses_another_model(tiny_model_dir, monkeypatch, tmp_path):
    from phishguard import model

    trained, metadata = model.load_model(tiny_model_dir)
    monkeypatch.setattr(model, "load_model", lambda model_dir=None: (type(trained)(**{**trained.__dict__, "version": "1.3"}), metadata))
    with pytest.raises(ValueError, match="judges model 1.4"):
        scorecard_v14.run_release(tiny_model_dir, tmp_path)
    assert not list(tmp_path.iterdir())


def test_the_table_of_the_limit_shows_what_a_looser_limit_buys_and_costs():
    rng = np.random.default_rng(4)
    validation = (np.repeat([0, 1], [4_000, 2_000]), np.concatenate([rng.beta(1, 12, 4_000), rng.beta(5, 2, 2_000)]))
    labels, scores = np.repeat([0, 1], [3_000, 1_000]), np.concatenate([rng.beta(1, 6, 3_000), rng.beta(5, 2, 1_000)])
    month = {"2026-08": np.arange(4_000) < 1_500, "2026-09": (np.arange(4_000) >= 1_500) & (labels == 0)}
    rows = scorecard_v14.limit_table(validation, None, labels, scores, month, {"set": np.array([0.2, 0.5, 0.9])})
    assert [row["limit"] for row in rows] == [0.01, 0.015, 0.02, 0.025, 0.03, None]
    thresholds = [row["threshold"] for row in rows]
    assert thresholds == sorted(thresholds, reverse=True)
    recalls = [row["long_tail_recall"] for row in rows]
    assert recalls == sorted(recalls) and all(row["long_tail_rate"] <= row["limit"] for row in rows if row["limit"])
    assert set(rows[0]["months"]) == {"2026-08", "2026-09"} and rows[0]["targeted"]["set"] == int((np.array([0.2, 0.5, 0.9]) >= thresholds[0]).sum())


def test_sources_md_describes_december_and_the_three_tables_of_v14(tmp_path):
    records = [data.DownloadRecord(key=source.key, url=source.url, filename=source.filename, size_bytes=1, sha256=source.sha256 or "", downloaded_at="2026-12-21", skipped=True)
               for source in data.SOURCES]
    targets = {"phishing_bare": 1_073, "phishing_deep": 344, "legitimate_bare": 6_111, "legitimate_news": 0, "legitimate_mixed": 180}
    derived = {
        "holdout_v14": {"rows": 12_000, "sha256": "a" * 64, "distinct_domains": 11_632, "targets": {**targets, "legitimate_news": 1_277}},
        "holdout_v14_december": {"rows": 7_708, "sha256": "b" * 64, "targets": targets, "phishing_rows_first_listed_after_october": 228},
        "longtail_august": {"rows": 6_291, "sha256": "c" * 64},
    }
    path = tmp_path / "SOURCES.md"
    data.write_sources_md(records, path, derived=derived)
    text = path.read_text(encoding="utf-8")
    assert "CC-MAIN-2026-51" in text and "commoncrawl_v14_blocks.csv" in text and all(value["sha256"] in text for value in derived.values())
    assert "same crawl month and mostly the same phishing list as the training additions" in text  # what the first one is not good for
    assert "228" in text and "never fitted on" in text
    # the two older hold-outs are training data since v1.4: the page must not call them validation data any more
    old = {"holdout": {"rows": 12_000, "sha256": "d" * 64, "targets": {**targets, "legitimate_news": 1_277}}, "holdout_v12": {"rows": 12_000, "sha256": "e" * 64, "targets": {**targets, "legitimate_news": 1_277}},
           "holdout_v13": {"rows": 12_000, "sha256": "f" * 64, "targets": {**targets, "legitimate_news": 1_277}}}
    data.write_sources_md(records, path, derived=old)
    lines = {name: next(line for line in path.read_text(encoding="utf-8").splitlines() if f"processed/{name}.csv`" in line) for name in old}
    assert "training data since v1.4" in lines["holdout"] and "training data since v1.4" in lines["holdout_v12"] and "limits the two thresholds since v1.4" in lines["holdout_v13"]
