"""Rates per crawl month (v1.4, target 4) and the August table that guards the thresholds of v1.4."""

from __future__ import annotations

import gzip

import numpy as np
import pandas as pd
import pytest

from phishguard import config, data, holdout, holdout_v14, months
from phishguard.calibration_v14 import wilson_interval
from phishguard.features import registered_domain
from phishguard.integrity import sha256_file


# --------------------------------------------------------------------------------------------------
# a rate whose rows come in blocks
# --------------------------------------------------------------------------------------------------


def test_the_block_interval_contains_the_rate_and_is_the_same_on_every_run():
    rng = np.random.default_rng(1)
    flagged, blocks = rng.random(5_000) < 0.02, rng.integers(0, 400, 5_000)
    low, high = months.block_interval(flagged, blocks)
    assert low < flagged.mean() < high and (low, high) == months.block_interval(flagged, blocks)


def test_independent_rows_give_the_interval_of_the_binomial_share():
    flagged = np.random.default_rng(2).random(6_000) < 0.02
    low, high = months.block_interval(flagged, np.arange(6_000))
    expected = wilson_interval(int(flagged.sum()), 6_000)
    assert (low, high) == (pytest.approx(expected[0], abs=0.0012), pytest.approx(expected[1], abs=0.0012))


def test_false_alarms_that_sit_together_in_a_few_blocks_widen_the_interval():
    blocks = np.repeat(np.arange(300), 20)
    spread, together = np.zeros(6_000, dtype=bool), np.zeros(6_000, dtype=bool)
    spread[::50] = True  # 120 false alarms, one here and one there
    together[:120] = True  # the same number in six blocks
    narrow, wide = months.block_interval(spread, blocks), months.block_interval(together, blocks)
    assert wide[1] - wide[0] > 2.5 * (narrow[1] - narrow[0])


def test_a_difference_of_two_months_is_drawn_block_by_block_on_both_sides():
    rng = np.random.default_rng(3)
    first = (rng.random(8_000) < 0.05, rng.integers(0, 500, 8_000))
    second = (rng.random(8_000) < 0.02, rng.integers(0, 500, 8_000))
    difference, low, high = months.block_difference(first, second)
    assert difference == pytest.approx(first[0].mean() - second[0].mean()) and 0 < low < difference < high
    assert months.block_difference(first, first)[1] < 0 < months.block_difference(first, first)[2]


def test_every_crawled_page_finds_the_block_it_was_read_from():
    pages = pd.DataFrame({"url": ["https://a.org/", "https://b.org/", "https://b.org/x"], "block": ["7", "9", "9"]})
    assert months.blocks_of(["https://b.org/", "https://a.org/"], [pages]).tolist() == [9, 7]
    with pytest.raises(KeyError, match="c.org"):
        months.blocks_of(["https://c.org/"], [pages])


# --------------------------------------------------------------------------------------------------
# the August table
# --------------------------------------------------------------------------------------------------


@pytest.fixture()
def environment(tmp_path, monkeypatch):
    raw, processed, bundled, reports = (tmp_path / name for name in ("raw", "processed", "bundled", "reports"))
    for folder in (raw, bundled):
        folder.mkdir()
    splits = pd.DataFrame({"url": ["http://a0.org/", "http://a1.org/", "http://a2.org/"], "label": 0, "source": "x", "split": ["train", "validation", "test"]})
    splits["domain"] = splits["url"].map(registered_domain)
    data.save_splits(splits, processed)
    for number, name in enumerate(months.TABLES_BEFORE_AUGUST, start=3):
        pd.DataFrame({"url": [f"http://a{number}.org/"], "label": 0, "source": "x", "domain": f"a{number}.org"}).to_csv(processed / f"{name}.csv", index=False)
    monkeypatch.setattr(holdout_v14, "_set_domains", lambda: {"a20.org"})
    names = {source.kind: source.filename for source in data.SOURCES}
    for number, kind in enumerate(("phishing_links", "phishing_links_newer", "phishing_links_december"), start=21):
        (raw / names[kind]).write_text(f"http://a{number}.org/login\n", encoding="utf-8")
    rows = [(f"https://www.a{n}.org/", "root", 9) for n in range(40)] + [(f"https://shop{n}.net/i/{n}", "deep", 9) for n in range(6)] + [("https://thin.org/", "root", 1)]
    bundle = bundled / config.BUNDLED_RANDOM_PAGES_AUGUST
    with gzip.open(bundle, "wt", encoding="utf-8", newline="") as handle:
        pd.DataFrame(rows, columns=["url", "kind", "domain_pages"]).assign(timestamp="20260810000000", block=1).to_csv(handle, index=False)
    monkeypatch.setattr(config, "BUNDLED_FILES_V13", {config.BUNDLED_RANDOM_PAGES_AUGUST: sha256_file(bundle)})
    monkeypatch.setattr(config, "LONGTAIL_AUGUST_HOME_PAGES", 15)
    monkeypatch.setattr(config, "LONGTAIL_AUGUST_OTHER_PAGES", 4)
    monkeypatch.setattr(config, "LONGTAIL_AUGUST_SHA256", "")
    return {"raw_dir": raw, "processed_dir": processed, "bundled_dir": bundled, "reports_dir": reports, "log": lambda text: None}


def test_the_august_table_holds_legitimate_pages_only_and_avoids_everything_the_project_knows(environment):
    stats = months.prepare_longtail_august(**environment)
    frame = holdout.load_holdout(environment["processed_dir"], months.AUGUST_FILENAME)
    assert len(frame) == stats["rows"] == 19 and set(frame["label"]) == {0} and set(frame["source"]) == {"commoncrawl"}
    taken = 3 + len(months.TABLES_BEFORE_AUGUST)
    forbidden = {f"a{n}.org" for n in (*range(taken), 20, 21, 22, 23)} | {"thin.org"}
    assert not forbidden & set(frame["domain"])
    assert "holdout_v14" in months.TABLES_BEFORE_AUGUST and "holdout_v14_december" in months.TABLES_BEFORE_AUGUST


def test_the_august_table_is_reproducible_and_cannot_change_once_frozen(environment, monkeypatch):
    first = months.prepare_longtail_august(**environment)
    assert first["sha256"] == months.prepare_longtail_august(**environment)["sha256"]
    path = environment["processed_dir"] / months.AUGUST_FILENAME
    before = path.read_bytes()
    monkeypatch.setattr(config, "LONGTAIL_AUGUST_SHA256", "0" * 64)
    with pytest.raises(data.HashMismatchError, match="frozen"):
        months.prepare_longtail_august(**environment)
    assert path.read_bytes() == before


@pytest.mark.skipif(not (config.PROCESSED_DIR / months.AUGUST_FILENAME).is_file(), reason="run scripts/build_holdout_december.py first")
def test_the_real_august_table_is_the_frozen_one_and_shares_no_domain_with_the_evaluation_sets():
    assert sha256_file(config.PROCESSED_DIR / months.AUGUST_FILENAME) == config.LONGTAIL_AUGUST_SHA256 != ""
    domains = set(holdout.load_holdout(filename=months.AUGUST_FILENAME)["domain"])
    for name in (*config.SPLIT_NAMES, *months.TABLES_BEFORE_AUGUST):
        assert not domains & set(data.load_table(name)["domain"]), name
