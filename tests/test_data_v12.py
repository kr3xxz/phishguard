"""v1.2 data: a second pinned crawl, internationalised-name blocks, the sources of the new hold-out."""

from __future__ import annotations

import gzip

import pytest

from phishguard import config, crawlindex, data

NOVEMBER = "CC-MAIN-2026-47"  # the crawl of v1.1: training pool
OCTOBER = "CC-MAIN-2026-43"  # added in v1.2: only for the fresh hold-out and the new targeted set
INDEX = "https://data.commoncrawl.org/cc-index/collections/{crawl}/indexes/{file}"


# --------------------------------------------------------------------------------------------------
# reading index blocks of either pinned crawl
# --------------------------------------------------------------------------------------------------


def test_a_block_of_the_october_crawl_is_asked_from_the_october_index(tmp_path):
    payload = gzip.compress(b"com,example)/ 20261008000000 {}\n")
    calls = []

    def fetch(url, start, length):
        calls.append((url, start, length))
        return payload

    text = data.read_block("cdx-00007.gz", 5, len(payload), cache_dir=tmp_path, fetch=fetch, crawl_id=OCTOBER)
    assert text == "com,example)/ 20261008000000 {}\n"
    assert calls == [(INDEX.format(crawl=OCTOBER, file="cdx-00007.gz"), 5, len(payload))]


def test_the_same_file_and_offset_of_two_crawls_are_two_cache_entries(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "RAW_DIR", tmp_path)  # the default cache lives under data/raw/commoncrawl/<crawl>
    november, october = gzip.compress(b"november line 1\n"), gzip.compress(b"october line 22\n")
    assert len(november) == len(october)
    answers = {INDEX.format(crawl=NOVEMBER, file="cdx-00001.gz"): november, INDEX.format(crawl=OCTOBER, file="cdx-00001.gz"): october}

    def fetch(url, start, length):
        return answers[url]

    first = data.read_block("cdx-00001.gz", 0, len(november), fetch=fetch, crawl_id=NOVEMBER)
    second = data.read_block("cdx-00001.gz", 0, len(october), fetch=fetch, crawl_id=OCTOBER)
    assert (first, second) == ("november line 1\n", "october line 22\n")
    cached = sorted(path.relative_to(tmp_path).as_posix() for path in tmp_path.rglob("*.gz"))
    assert cached == [
        f"commoncrawl/{OCTOBER}/blocks/cdx-00001_0_{len(october)}.gz",
        f"commoncrawl/{NOVEMBER}/blocks/cdx-00001_0_{len(november)}.gz",
    ]


def test_a_crawl_that_is_not_pinned_cannot_be_read(tmp_path):
    def fetch(url, start, length):
        raise AssertionError("an unpinned crawl must be refused before anything is requested")

    with pytest.raises(ValueError, match="not a pinned crawl"):
        data.read_block("cdx-00001.gz", 0, 10, cache_dir=tmp_path, fetch=fetch, crawl_id="CC-MAIN-2026-25")
    assert list(tmp_path.iterdir()) == []


class _Response:
    def __init__(self, body: bytes) -> None:
        self._body = body

    def __enter__(self):
        return self

    def __exit__(self, *error) -> bool:
        return False

    def read(self) -> bytes:
        return self._body


def test_range_requests_go_to_the_index_of_a_pinned_crawl_and_to_no_other(monkeypatch):
    requested = []

    def urlopen(request, timeout):
        requested.append((request.full_url, request.get_header("Range")))
        return _Response(b"0123456789")

    monkeypatch.setattr(data.urllib.request, "urlopen", urlopen)
    for crawl in (NOVEMBER, OCTOBER):
        assert data.fetch_range(INDEX.format(crawl=crawl, file="cdx-00003.gz"), 100, 10) == b"0123456789"
    assert requested == [
        (INDEX.format(crawl=NOVEMBER, file="cdx-00003.gz"), "bytes=100-109"),
        (INDEX.format(crawl=OCTOBER, file="cdx-00003.gz"), "bytes=100-109"),
    ]
    refused = (
        INDEX.format(crawl="CC-MAIN-2026-25", file="cdx-00003.gz"),  # a crawl nobody pinned (v1.3 pinned September and August, v1.7 July)
        INDEX.format(crawl=OCTOBER, file="../../../../crawl-data/page.warc.gz"),  # page content
        INDEX.format(crawl=OCTOBER, file="cdx-00003.gz").replace("https://", "http://"),
        INDEX.format(crawl=OCTOBER, file="cdx-00003.gz") + "?x=1",
    )
    for url in refused:
        with pytest.raises(ValueError, match="refusing to download"):
            data.fetch_range(url, 0, 10)
    assert len(requested) == 2


def test_every_v12_bundle_file_is_pinned_and_unchanged():
    assert config.BUNDLED_RANDOM_PAGES_OCTOBER in config.BUNDLED_FILES_V12  # the legitimate pool of the v1.2 hold-out
    for name, digest in config.BUNDLED_FILES_V12.items():
        assert data.sha256_file(config.BUNDLED_DIR / name) == digest, name


def _records() -> list:
    return [
        data.DownloadRecord(key=source.key, url=source.url, filename=source.filename, size_bytes=123,
                            sha256=source.sha256 or "", downloaded_at="2026-12-03", skipped=True)
        for source in data.SOURCES
    ]


def test_the_older_phishing_file_is_dated_by_its_last_change_and_not_only_by_its_commit():
    # v1.1 called it "snapshot of 2026-10-02". That is the day of the pinned commit; the file of links
    # was last changed on 22 December 2025 (GitHub listing read in v1.2, Phase A), and v1.2 relies on
    # that: the newer file holds what was listed after it.
    older = next(source for source in config.DATA_SOURCES if source["key"] == "phishing_database")
    assert "last changed 2025-12-22" in older["title"] and "commit of 2026-10-02" in older["title"]
    assert "snapshot of 2026-10-02" not in older["title"]


def test_sources_md_describes_the_october_crawl_and_the_v12_bundle(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "BUNDLED_FILES_V12", {config.BUNDLED_RANDOM_PAGES_OCTOBER: "a" * 64, config.BUNDLED_IDN_PAGES: "b" * 64})
    path = tmp_path / "SOURCES.md"
    data.write_sources_md(_records(), path)
    text = path.read_text(encoding="utf-8")
    assert OCTOBER in text and INDEX.format(crawl=OCTOBER, file="") in text
    assert "commoncrawl_v12_blocks.csv" in text and "scripts/build_crawl_snapshot_v12.py" in text
    for name, digest in config.BUNDLED_FILES_V12.items():
        assert f"`bundled/{name}`" in text and digest in text


def test_sources_md_counts_the_v12_hold_out_by_origin(tmp_path):
    report = {
        "rows": 12_000, "sha256": "c" * 64,
        "targets": {"phishing_bare": 3_357, "phishing_deep": 1_075, "legitimate_bare": 6_111, "legitimate_news": 1_277, "legitimate_mixed": 180},
    }
    path = tmp_path / "SOURCES.md"
    data.write_sources_md(_records(), path, derived={"holdout_v12": report})
    line = next(line for line in path.read_text(encoding="utf-8").splitlines() if "holdout_v12.csv" in line)
    assert "12,000 rows" in line and "c" * 64 in line
    assert "4,432 phishing links" in line and "6,291 pages" in line and "1,277 news articles" in line
    # "Evaluation only" until v1.3, which made the set validation data (tests/test_data_v13.py)
    assert "The fresh hold-out of v1.2" in line


def test_sources_md_says_that_the_hold_out_of_v11_is_validation_data_now(tmp_path):
    report = {
        "rows": 12_000, "sha256": "e" * 64,
        "targets": {"phishing_bare": 3_357, "phishing_deep": 1_075, "legitimate_bare": 6_111, "legitimate_news": 1_277, "legitimate_mixed": 180},
    }
    path = tmp_path / "SOURCES.md"
    data.write_sources_md(_records(), path, derived={"holdout": report})
    line = next(line for line in path.read_text(encoding="utf-8").splitlines() if "`data/processed/holdout.csv`" in line)
    assert "12,000 rows" in line and "e" * 64 in line
    assert "long-tail validation set of v1.2 and v1.3" in line and "training data since v1.4" in line  # until v1.3: "never fitted on"
    assert "Evaluation only" not in line  # true for v1.1, which scored it once; v1.2 takes a threshold limit from it


def test_sources_md_counts_the_long_tail_additions_by_origin(tmp_path):
    report = {
        "rows": 34_983, "distinct_domains": 33_169, "sha256": "d" * 64,
        "sizes": {"legitimate_bare": 17_051, "legitimate_deep": 4_067, "phishing_bare": 9_367, "phishing_deep": 3_000},
        "internationalised": {"added": 128},
        "subdomain_pages": {"per_site": 3, "available": 1_983, "added": 1_370},
    }
    path = tmp_path / "SOURCES.md"
    data.write_sources_md(_records(), path, derived={"train_additions_v12": report})
    line = next(line for line in path.read_text(encoding="utf-8").splitlines() if "train_additions_v12.csv" in line)
    assert "34,983 rows on 33,169 registered domains" in line and "d" * 64 in line
    assert "17,051 home pages" in line and "4,067 other pages" in line and "128 home pages of sites with internationalised names" in line
    assert "1,370 home pages on other hosts of the same sites (at most 3 per site)" in line
    assert "12,367 phishing links of the older Phishing.Database file" in line and "Training only" in line


def test_the_feature_cache_is_tied_to_every_module_that_decides_a_feature_value(tmp_path, monkeypatch):
    # The name of a cache file is a hash of the table and of the code that computes features. idn.py
    # joined that code in v1.2 (how a name in another alphabet is read); a cache computed before a
    # change to it must not be served afterwards.
    from pathlib import Path

    import pandas as pd

    from phishguard import idn

    assert {module.__name__.rsplit(".", 1)[1] for module in data.FEATURE_CODE} == {
        "features", "config", "hosting", "reputation", "crawlindex", "idn",
    }
    pd.DataFrame({"url": ["https://www.example.org/"], "label": [0], "source": ["x"], "domain": ["example.org"]}).to_csv(
        tmp_path / "train.csv", index=False, encoding="utf-8", lineterminator="\n"
    )
    before = data._feature_cache_paths("train", tmp_path)
    changed = tmp_path / "idn_changed.py"
    changed.write_bytes(Path(idn.__file__).read_bytes() + b"\n# one more line\n")
    monkeypatch.setattr(idn, "__file__", str(changed))
    after = data._feature_cache_paths("train", tmp_path)
    assert after != before and after[0].name.startswith("features_train_")


def test_the_v12_hold_out_is_a_table_that_loads_with_its_features(tmp_path):
    import pandas as pd

    table = pd.DataFrame(
        {
            "url": ["https://www.example.org/", "http://198.51.100.7/login.php"],
            "label": [0, 1],
            "source": ["commoncrawl", "phishing_database"],
            "domain": ["example.org", "198.51.100.7"],
        }
    )
    table.to_csv(tmp_path / "holdout_v12.csv", index=False, encoding="utf-8", lineterminator="\n")
    frame = data.load_feature_frame("holdout_v12", tmp_path)
    assert frame["url"].tolist() == table["url"].tolist() and frame["label"].tolist() == [0, 1]
    assert frame["host_is_ip"].tolist() == [0.0, 1.0]
    assert data.load_feature_frame("holdout_v12", tmp_path)["url_norm"].tolist() == frame["url_norm"].tolist()  # from the cache


# --------------------------------------------------------------------------------------------------
# index blocks that hold internationalised names
# --------------------------------------------------------------------------------------------------


def _table(keys: list[str]) -> crawlindex.BlockTable:
    return crawlindex.BlockTable(
        keys=[f"{key} 20261008000000" for key in keys],
        files=["cdx-00000.gz"] * len(keys),
        offsets=list(range(0, 1000 * len(keys), 1000)),
        lengths=[1000] * len(keys),
    )


IDN_KEYS = [
    "com,example)/",  # 0: plain
    "com,xn--mller-kva)/",  # 1: internationalised name under .com
    "com,xn--mller-kva)/seite",  # 2
    "com,xn--strae-oqa)/",  # 3
    "de,xn--mnchen-3ya)/",  # 4: under .de
    "org,wikipedia,xn--tst-qla)/",  # 5: only a subdomain is internationalised, the site is not
    "xn--p1ai,xn--80aswg)/",  # 6: internationalised top-level domain
    "xn--p1ai,xn--80aswg,www2)/kontakt",  # 7
]


def test_blocks_of_internationalised_names_are_found_and_capped_per_ending():
    table = _table(IDN_KEYS)
    picked = crawlindex.idn_blocks(table, per_suffix=2, seed=42)
    assert picked == sorted(picked) and len(picked) == 5
    assert {4, 6, 7} <= set(picked)  # .de has one such block, the Cyrillic ending two: all taken
    assert len(set(picked) & {1, 2, 3}) == 2  # .com has three: two are taken
    assert not set(picked) & {0, 5}


def test_the_choice_of_blocks_depends_only_on_the_seed():
    table = _table(IDN_KEYS)
    assert crawlindex.idn_blocks(table, per_suffix=1, seed=7) == crawlindex.idn_blocks(table, per_suffix=1, seed=7)
    choices = {tuple(crawlindex.idn_blocks(table, per_suffix=1, seed=seed)) for seed in range(40)}
    assert len(choices) > 1  # another seed can take another block of an ending


@pytest.mark.parametrize(
    ("host", "expected"),
    [
        ("xn--mller-kva.com", True),
        ("www.xn--mller-kva.com", True),
        ("xn--80aswg.xn--p1ai", True),
        ("shop.example.xn--p1ai", True),  # a plain name under an internationalised ending
        ("example.xn--zckzah", True),  # an ending that the suffix list does not know is still read label by label
        ("xn--tst-qla.wikipedia.org", False),  # the registered domain itself is plain
        ("example.com", False),
        ("192.168.1.10", False),
        ("", False),
    ],
)
def test_a_site_is_internationalised_when_its_registered_domain_is(host, expected):
    assert crawlindex.is_idn_site(host) is expected
