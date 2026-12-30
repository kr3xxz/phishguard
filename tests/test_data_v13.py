"""v1.3 data: a third pinned crawl, the sources and tables of the new hold-out, what SOURCES.md says."""

from __future__ import annotations

import gzip

import pandas as pd
import pytest

from phishguard import config, data

SEPTEMBER = "CC-MAIN-2026-39"  # added in v1.3: only for the fresh hold-out of v1.3
AUGUST = "CC-MAIN-2026-34"  # added in v1.3: training pages of a second crawl month
INDEX = "https://data.commoncrawl.org/cc-index/collections/{crawl}/indexes/{file}"
TARGETS = {"phishing_bare": 3_357, "phishing_deep": 1_075, "legitimate_bare": 6_111, "legitimate_news": 1_277, "legitimate_mixed": 180}


def test_a_block_of_the_september_crawl_is_asked_from_the_september_index(tmp_path):
    payload = gzip.compress(b"com,example)/ 20260908000000 {}\n")
    calls = []

    def fetch(url, start, length):
        calls.append((url, start, length))
        return payload

    text = data.read_block("cdx-00007.gz", 5, len(payload), cache_dir=tmp_path, fetch=fetch, crawl_id=SEPTEMBER)
    assert text == "com,example)/ 20260908000000 {}\n"
    assert calls == [(INDEX.format(crawl=SEPTEMBER, file="cdx-00007.gz"), 5, len(payload))]
    assert config.HOLDOUT_V13_CRAWL_ID == SEPTEMBER and config.crawl_dir(SEPTEMBER).name == SEPTEMBER


def test_only_the_pinned_crawls_can_be_read(tmp_path):
    # v1.4 pinned a fifth crawl, December, for its evaluation set (test_holdout_december.py)
    assert set(config.CRAWL_BLOCK_TABLES) == {"CC-MAIN-2026-47", "CC-MAIN-2026-43", SEPTEMBER, AUGUST, "CC-MAIN-2026-51", "CC-MAIN-2026-30"}  # July: v1.7
    assert config.TRAINING_V13_CRAWL_ID == AUGUST

    def fetch(url, start, length):
        raise AssertionError("an unpinned crawl must be refused before anything is requested")

    with pytest.raises(ValueError, match="not a pinned crawl"):
        data.read_block("cdx-00001.gz", 0, 10, cache_dir=tmp_path, fetch=fetch, crawl_id="CC-MAIN-2026-25")
    with pytest.raises(ValueError, match="refusing to download"):
        data.fetch_range(INDEX.format(crawl="CC-MAIN-2026-25", file="cdx-00003.gz"), 0, 10)


def test_every_v13_bundle_file_is_pinned_and_unchanged():
    assert config.BUNDLED_RANDOM_PAGES_SEPTEMBER in config.BUNDLED_FILES_V13  # the legitimate pool of the v1.3 hold-out
    assert config.BUNDLED_RANDOM_PAGES_V13 in config.BUNDLED_FILES_V13  # the training pool of v1.3, November
    assert config.BUNDLED_RANDOM_PAGES_AUGUST in config.BUNDLED_FILES_V13  # the training pool of v1.3, August
    for name, digest in config.BUNDLED_FILES_V13.items():
        assert data.sha256_file(config.BUNDLED_DIR / name) == digest, name


def test_the_new_gdelt_days_are_pinned_and_used_by_nothing_else():
    days = set(config.GDELT_HOLDOUT_V13_DAYS)
    assert len(days) >= 2
    assert not days & (set(config.GDELT_DAYS) | set(config.GDELT_HOLDOUT_DAYS) | set(config.GDELT_HOLDOUT_V12_DAYS))
    sources = [source for source in data.SOURCES if source.kind == "gdelt_holdout_v13"]
    assert {source.key for source in sources} == {f"gdelt_{day}" for day in days}
    assert all(source.sha256 and len(source.sha256) == 64 for source in sources)


def _records() -> list:
    return [
        data.DownloadRecord(key=source.key, url=source.url, filename=source.filename, size_bytes=123,
                            sha256=source.sha256 or "", downloaded_at="2026-12-03", skipped=True)
        for source in data.SOURCES
    ]


def test_sources_md_describes_the_september_crawl_and_the_v13_bundle(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "BUNDLED_FILES_V13", {config.BUNDLED_RANDOM_PAGES_SEPTEMBER: "a" * 64, config.BUNDLED_RANDOM_PAGES_V13: "b" * 64})
    path = tmp_path / "SOURCES.md"
    data.write_sources_md(_records(), path)
    text = path.read_text(encoding="utf-8")
    assert SEPTEMBER in text and INDEX.format(crawl=SEPTEMBER, file="") in text
    assert "commoncrawl_v13_blocks.csv" in text and "scripts/build_crawl_snapshot_v13.py" in text
    # the two training pools were measured in Phase B and not used: the page must not claim otherwise
    assert "no row of any table comes from" in text and AUGUST in text
    for name, digest in config.BUNDLED_FILES_V13.items():
        assert f"`bundled/{name}`" in text and digest in text


def test_sources_md_counts_the_v13_hold_out_by_origin(tmp_path):
    report = {"rows": 12_000, "sha256": "c" * 64, "targets": TARGETS}
    path = tmp_path / "SOURCES.md"
    data.write_sources_md(_records(), path, derived={"holdout_v13": report})
    line = next(line for line in path.read_text(encoding="utf-8").splitlines() if "holdout_v13.csv" in line)
    assert "12,000 rows" in line and "c" * 64 in line
    assert "4,432 phishing links" in line and "6,291 pages" in line and "1,277 news articles" in line
    assert "September" in line and "Evaluation only" in line


def test_sources_md_says_that_the_hold_out_of_v12_is_validation_data_now(tmp_path):
    report = {"rows": 12_000, "sha256": "e" * 64, "targets": TARGETS}
    path = tmp_path / "SOURCES.md"
    data.write_sources_md(_records(), path, derived={"holdout_v12": report})
    line = next(line for line in path.read_text(encoding="utf-8").splitlines() if "`data/processed/holdout_v12.csv`" in line)
    assert "12,000 rows" in line and "e" * 64 in line
    assert "second long-tail validation set of v1.3" in line and "training data since v1.4" in line  # until v1.3: "never fitted on"
    assert "Evaluation only" not in line  # true for v1.2, which scored it once; v1.3 takes a threshold limit from it


def test_the_v13_hold_out_is_a_table_that_loads_with_its_features(tmp_path):
    table = pd.DataFrame(
        {
            "url": ["https://www.example.org/", "http://198.51.100.7/login.php"],
            "label": [0, 1],
            "source": ["commoncrawl", "phishing_database"],
            "domain": ["example.org", "198.51.100.7"],
        }
    )
    table.to_csv(tmp_path / "holdout_v13.csv", index=False, encoding="utf-8", lineterminator="\n")
    frame = data.load_feature_frame("holdout_v13", tmp_path)
    assert frame["url"].tolist() == table["url"].tolist() and frame["label"].tolist() == [0, 1]
    assert frame["host_is_ip"].tolist() == [0.0, 1.0]
    assert data.load_feature_frame("holdout_v13", tmp_path)["url_norm"].tolist() == frame["url_norm"].tolist()  # from the cache
