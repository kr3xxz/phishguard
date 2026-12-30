"""Tests for download verification, cleaning, label mapping and the domain-grouped split."""

from __future__ import annotations

import hashlib
import zipfile

import numpy as np
import pandas as pd
import pytest

from phishguard import config, data
from phishguard.features import normalise_url, registered_domain

# --------------------------------------------------------------------------------------------------
# hashing and download
# --------------------------------------------------------------------------------------------------


def _source(sha256: str | None, filename: str = "sample.bin") -> data.Source:
    return data.Source(
        key="sample",
        kind="phiusiil",
        title="Sample",
        url="https://downloads.example.invalid/sample.bin",
        filename=filename,
        sha256=sha256,
        licence="CC0",
        licence_url="https://example.invalid/licence",
        page_url="https://example.invalid/page",
        citation="none",
    )


def _failing_fetch(url, target):
    raise AssertionError("the network must not be used when a verified file already exists")


def test_sha256_file_matches_hashlib(tmp_path):
    payload = b"phishguard" * 100_000
    path = tmp_path / "blob.bin"
    path.write_bytes(payload)
    assert data.sha256_file(path) == hashlib.sha256(payload).hexdigest()


def test_download_is_skipped_when_the_file_exists_and_its_hash_matches(tmp_path):
    payload = b"already here"
    (tmp_path / "sample.bin").write_bytes(payload)
    source = _source(hashlib.sha256(payload).hexdigest())

    record = data.download_source(source, raw_dir=tmp_path, fetch=_failing_fetch)

    assert record.skipped is True
    assert record.sha256 == source.sha256
    assert record.size_bytes == len(payload)


def test_download_fetches_a_missing_file_and_records_it(tmp_path):
    payload = b"fresh bytes"
    calls = []

    def fetch(url, target):
        calls.append(url)
        target.write_bytes(payload)

    source = _source(hashlib.sha256(payload).hexdigest())
    record = data.download_source(source, raw_dir=tmp_path, fetch=fetch)

    assert calls == [source.url]
    assert record.skipped is False
    assert (tmp_path / "sample.bin").read_bytes() == payload
    assert record.sha256 == hashlib.sha256(payload).hexdigest()
    assert record.size_bytes == len(payload)
    assert record.url == source.url
    assert len(record.downloaded_at) == 10  # ISO date, e.g. 2026-12-02


def test_download_rejects_a_file_whose_hash_differs_from_the_pin(tmp_path):
    def fetch(url, target):
        target.write_bytes(b"tampered")

    source = _source(hashlib.sha256(b"expected").hexdigest())
    with pytest.raises(data.HashMismatchError):
        data.download_source(source, raw_dir=tmp_path, fetch=fetch)
    assert not (tmp_path / "sample.bin").exists()  # an unverified file is never left in place


def test_an_existing_file_with_the_wrong_hash_is_downloaded_again(tmp_path):
    good = b"good"
    (tmp_path / "sample.bin").write_bytes(b"corrupted partial download")

    def fetch(url, target):
        target.write_bytes(good)

    record = data.download_source(_source(hashlib.sha256(good).hexdigest()), raw_dir=tmp_path, fetch=fetch)
    assert record.skipped is False
    assert (tmp_path / "sample.bin").read_bytes() == good


def test_first_download_without_a_pin_records_the_observed_hash(tmp_path):
    payload = b"unpinned"

    def fetch(url, target):
        target.write_bytes(payload)

    record = data.download_source(_source(None), raw_dir=tmp_path, fetch=fetch)
    assert record.sha256 == hashlib.sha256(payload).hexdigest()


# --------------------------------------------------------------------------------------------------
# labels
# --------------------------------------------------------------------------------------------------


def test_label_mapping_makes_phishing_1_and_legitimate_0():
    raw = pd.Series([1, 0, 1, 1, 0])
    mapped = data.normalise_labels(raw, legitimate_value=1, phishing_value=0)
    assert mapped.tolist() == [0, 1, 0, 0, 1]


def test_label_mapping_accepts_numeric_strings():
    mapped = data.normalise_labels(pd.Series(["1", "0"]), legitimate_value=1, phishing_value=0)
    assert mapped.tolist() == [0, 1]


def test_label_mapping_handles_text_labels():
    raw = pd.Series(["legitimate", "phishing", " phishing "])
    mapped = data.normalise_labels(raw, legitimate_value="legitimate", phishing_value="phishing")
    assert mapped.tolist() == [0, 1, 1]


def test_label_mapping_rejects_unknown_values():
    with pytest.raises(ValueError, match="unexpected label"):
        data.normalise_labels(pd.Series([1, 0, 2]), legitimate_value=1, phishing_value=0)


def test_phiusiil_label_direction_in_config_is_raw_1_legitimate():
    # Proven in Phase 1 from class counts and examples; see docs/DATA_CARD.md.
    assert config.PHIUSIIL_LEGITIMATE_VALUE == 1
    assert config.PHIUSIIL_PHISHING_VALUE == 0


# --------------------------------------------------------------------------------------------------
# cleaning
# --------------------------------------------------------------------------------------------------


def _frame(rows):
    return pd.DataFrame(rows, columns=["url", "label"]).assign(source="test")


def test_clean_strips_whitespace_and_drops_empty_rows():
    cleaned, stats = data.clean(_frame([("  https://a.example.com  ", 0), ("", 1), ("   ", 1), ("http://b.example.net/x", 1)]))
    assert cleaned["url"].tolist() == ["https://a.example.com", "http://b.example.net/x"]
    assert stats["rows_in"] == 4
    assert stats["dropped_empty"] == 2
    assert stats["rows_out"] == 2


def test_clean_drops_invalid_rows_and_counts_each_reason():
    cleaned, stats = data.clean(
        _frame(
            [
                ("https://ok.example.com", 0),
                ("javascript:alert(1)", 1),
                ("ftp://files.example.com/a", 1),
                ("http://bad host.example.com/", 1),
                ("http://", 1),
            ]
        )
    )
    assert cleaned["url"].tolist() == ["https://ok.example.com"]
    assert stats["dropped_invalid"] == 4
    assert stats["invalid_reasons"] == {"unsupported_scheme": 2, "whitespace": 1, "no_host": 1}


def test_clean_removes_exact_duplicates_and_counts_them():
    cleaned, stats = data.clean(
        _frame([("https://a.example.com", 0), ("https://a.example.com", 0), ("https://a.example.com ", 0), ("http://b.example.net", 1)])
    )
    assert cleaned["url"].tolist() == ["https://a.example.com", "http://b.example.net"]
    assert stats["dropped_exact_duplicates"] == 2


def test_clean_drops_urls_with_conflicting_labels_and_counts_them():
    cleaned, stats = data.clean(
        _frame(
            [
                ("https://same.example.com/x", 0),
                ("https://same.example.com/x", 1),
                ("https://same.example.com/x", 1),
                ("https://fine.example.org", 0),
            ]
        )
    )
    assert cleaned["url"].tolist() == ["https://fine.example.org"]
    assert stats["conflicting_urls"] == 1
    assert stats["dropped_conflicting_rows"] == 3


def test_clean_collapses_urls_that_differ_only_by_scheme_www_or_root_slash():
    cleaned, stats = data.clean(
        _frame([("https://www.a.example.com", 0), ("http://a.example.com/", 0), ("a.example.com", 0), ("http://b.example.net/x", 1)])
    )
    assert cleaned["url"].tolist() == ["https://www.a.example.com", "http://b.example.net/x"]
    assert stats["dropped_exact_duplicates"] == 0
    assert stats["dropped_normalised_duplicates"] == 2


def test_clean_treats_scheme_and_www_variants_with_different_labels_as_a_conflict():
    cleaned, stats = data.clean(
        _frame([("https://www.a.example.com", 0), ("http://a.example.com/", 1), ("https://fine.example.org", 0)])
    )
    assert cleaned["url"].tolist() == ["https://fine.example.org"]
    assert stats["conflicting_urls"] == 1
    assert stats["dropped_conflicting_rows"] == 2


def test_clean_output_has_integer_labels_and_a_fresh_index():
    cleaned, _ = data.clean(_frame([("", 1), ("https://a.example.com", 0), ("http://b.example.net", 1)]))
    assert cleaned.index.tolist() == [0, 1]
    assert set(cleaned["label"].unique()) <= {0, 1}
    assert list(cleaned.columns) == ["url", "label", "source"]


# --------------------------------------------------------------------------------------------------
# loaders (tiny files written by the test, in the real formats)
# --------------------------------------------------------------------------------------------------


def test_load_phiusiil_reads_only_url_and_label_and_maps_raw_1_to_legitimate(tmp_path):
    table = "\ufeffFILENAME,URL,URLLength,Title,label\n1.txt,https://www.good.example.com,28,NA,1\n2.txt,http://bad.example.xyz/login,30,null,0\n"
    archive = tmp_path / "phiusiil.zip"
    with zipfile.ZipFile(archive, "w") as handle:
        handle.writestr(config.PHIUSIIL_CSV_MEMBER, table.encode("utf-8"))

    frame = data.load_phiusiil(archive)

    assert list(frame.columns) == ["url", "label", "source"]
    assert frame["url"].tolist() == ["https://www.good.example.com", "http://bad.example.xyz/login"]
    assert frame["label"].tolist() == [0, 1]
    assert set(frame["source"]) == {"phiusiil"}


def test_load_mendeley_reads_only_url_and_status(tmp_path):
    path = tmp_path / "mendeley.csv"
    path.write_text(
        "url,length_url,page_rank,status\nhttp://www.good.example.org/a/b.pdf,35,5,legitimate\nhttp://bad.example.top/x.php?e=1,32,0,phishing\n",
        encoding="utf-8",
    )
    frame = data.load_mendeley(path)
    assert frame["url"].tolist() == ["http://www.good.example.org/a/b.pdf", "http://bad.example.top/x.php?e=1"]
    assert frame["label"].tolist() == [0, 1]
    assert set(frame["source"]) == {"mendeley"}


def test_load_gdelt_urls_returns_the_last_of_58_tab_separated_columns(tmp_path):
    def row(url):
        return "\t".join(["x"] * 57 + [url])

    archive = tmp_path / "gdelt.zip"
    with zipfile.ZipFile(archive, "w") as handle:
        handle.writestr(
            "20230101.export.CSV",
            "\n".join([row("https://news.example.com/2023/01/a-story"), row("https://news.example.com/2023/01/a-story"), row('https://other.example.org/b?x="1"')]) + "\n",
        )
    urls = data.load_gdelt_urls(archive)
    assert urls == ["https://news.example.com/2023/01/a-story", "https://news.example.com/2023/01/a-story", 'https://other.example.org/b?x="1"']


def test_load_gdelt_urls_rejects_a_file_with_an_unexpected_number_of_columns(tmp_path):
    archive = tmp_path / "gdelt.zip"
    with zipfile.ZipFile(archive, "w") as handle:
        handle.writestr("20230101.export.CSV", "a\tb\thttps://news.example.com/x\n")
    with pytest.raises(ValueError, match="58 columns"):
        data.load_gdelt_urls(archive)


# --------------------------------------------------------------------------------------------------
# supplement of legitimate deep URLs
# --------------------------------------------------------------------------------------------------


def _candidates():
    urls = [f"https://www.news.example.com/2023/story-{i}" for i in range(10)]
    urls += [f"http://other.example.org/article/{i}.html" for i in range(3)]
    urls += ["https://bare.example.net/", "https://bare2.example.net", "not a url", "ftp://files.example.com/a"]
    urls += ["http://news.example.com/2023/story-1", "https://www.news.example.com/2023/story-1"]  # same page twice
    return urls


def test_supplement_keeps_only_valid_deep_urls_and_caps_each_domain():
    out = data.build_deep_url_supplement(_candidates(), n_target=100, per_domain_cap=2, seed=42)
    assert list(out.columns) == ["url", "label", "source"]
    assert (out["label"] == 0).all() and (out["source"] == "gdelt").all()
    assert out["url"].map(registered_domain).value_counts().to_dict() == {"example.com": 2, "example.org": 2}
    assert not out["url"].str.contains("bare").any()
    assert out["url"].map(normalise_url).is_unique


def test_supplement_respects_the_target_size_and_is_deterministic_whatever_the_input_order():
    urls = [f"https://www.news-site-{i % 40}.com/section/page-{i}" for i in range(400)]
    first = data.build_deep_url_supplement(urls, n_target=25, per_domain_cap=3, seed=42)
    again = data.build_deep_url_supplement(list(reversed(urls)), n_target=25, per_domain_cap=3, seed=42)
    other = data.build_deep_url_supplement(urls, n_target=25, per_domain_cap=3, seed=7)
    assert len(first) == 25
    assert first["url"].tolist() == again["url"].tolist()
    assert first["url"].tolist() != other["url"].tolist()


def _query_pool():
    urls = [f"https://www.news-site-{i}.com/story/{i}" for i in range(50)]
    urls += [f"https://www.query-site-{i}.com/item?id={i}" for i in range(20)]
    return urls


def test_supplement_takes_query_urls_first_up_to_their_own_target():
    out = data.build_deep_url_supplement(_query_pool(), n_target=30, n_query_target=8, per_domain_cap=3, seed=42)
    assert len(out) == 30
    assert int(out["url"].str.contains("?", regex=False).sum()) == 8


def test_supplement_query_target_is_limited_by_what_the_pool_has():
    out = data.build_deep_url_supplement(_query_pool(), n_target=30, n_query_target=100, per_domain_cap=3, seed=42)
    assert len(out) == 30
    assert int(out["url"].str.contains("?", regex=False).sum()) == 20


def test_supplement_domain_cap_counts_query_and_path_urls_together():
    urls = [f"https://www.one-site.com/item?id={i}" for i in range(5)] + [f"https://www.one-site.com/story/{i}" for i in range(5)]
    out = data.build_deep_url_supplement(urls, n_target=100, n_query_target=3, per_domain_cap=4, seed=42)
    assert len(out) == 4
    assert int(out["url"].str.contains("?", regex=False).sum()) == 3


def test_supplement_does_not_count_a_fragment_as_something_after_the_host():
    urls = ["https://www.a-site.com/#section", "https://www.b-site.com#top", "https://www.c-site.com/page#top"]
    out = data.build_deep_url_supplement(urls, n_target=10, per_domain_cap=5, seed=42)
    assert out["url"].tolist() == ["https://www.c-site.com/page#top"]


def test_supplement_returns_what_exists_when_the_target_cannot_be_met():
    out = data.build_deep_url_supplement(_candidates(), n_target=1000, per_domain_cap=50, seed=42)
    assert len(out) == 13  # 10 + 3 distinct deep pages


# --------------------------------------------------------------------------------------------------
# audit
# --------------------------------------------------------------------------------------------------


def _audit_frame():
    rows = [
        ("https://www.a.example.com", 0),
        ("https://www.b.example.org", 0),
        ("https://c.example.net/path", 0),
        ("http://d.example.xyz/login?x=1", 1),
        ("http://www.e.example.top", 1),
        ("https://f.example.com/", 1),
    ]
    cleaned, _ = data.clean(_frame(rows))
    return cleaned


def test_audit_reports_scheme_www_and_path_rates_per_class():
    report = data.audit(_audit_frame())
    legit, phish = report["classes"]["legitimate"], report["classes"]["phishing"]
    assert legit["rows"] == 3 and phish["rows"] == 3
    assert report["rows"] == 6 and report["phishing_share"] == pytest.approx(0.5)
    assert legit["scheme"] == {"https": 1.0, "http": 0.0, "none": 0.0}
    assert phish["scheme"]["http"] == pytest.approx(2 / 3)
    assert legit["www_rate"] == pytest.approx(2 / 3)
    assert phish["www_rate"] == pytest.approx(1 / 3)
    assert legit["path_rate"] == pytest.approx(1 / 3)
    assert phish["path_rate"] == pytest.approx(1 / 3)  # "/" alone is not counted as a path
    assert phish["root_slash_rate"] == pytest.approx(1 / 3)
    assert phish["query_rate"] == pytest.approx(1 / 3)
    assert legit["bare_homepage_rate"] == pytest.approx(2 / 3)
    assert legit["length"]["max"] == len("https://c.example.net/path")
    assert legit["distinct_domains"] == 3
    assert ["com", 1] in phish["top_tlds"]


def test_audit_counts_subdomains_other_than_www():
    cleaned, _ = data.clean(
        _frame([("https://www.example.com", 0), ("https://www.shop.example.com", 0), ("http://login.example.net/x", 1), ("http://example.org", 1)])
    )
    report = data.audit(cleaned)
    assert report["classes"]["legitimate"]["subdomain_rate"] == pytest.approx(0.5)
    assert report["classes"]["phishing"]["subdomain_rate"] == pytest.approx(0.5)
    names = [rule["name"] for rule in report["shortcuts"]]
    assert "host is the registered domain only (no subdomain besides www)" in names


def test_audit_scores_each_shortcut_rule_as_a_one_line_classifier():
    report = data.audit(_audit_frame())
    rules = {rule["name"]: rule for rule in report["shortcuts"]}
    https = rules["scheme is https"]
    assert https["legitimate_rate"] == pytest.approx(1.0)
    assert https["phishing_rate"] == pytest.approx(1 / 3)
    # "https means legitimate" gets 3 legitimate + 2 phishing right out of 6
    assert https["accuracy"] == pytest.approx(5 / 6)
    exact = rules["matches https://www.<host> exactly (no path, no slash)"]
    assert exact["legitimate_rate"] == pytest.approx(2 / 3)
    assert exact["phishing_rate"] == 0.0


# --------------------------------------------------------------------------------------------------
# domain-grouped split
# --------------------------------------------------------------------------------------------------


def _synthetic(n_domains: int = 900, seed: int = 7) -> pd.DataFrame:
    rng = np.random.default_rng(seed)
    rows = []
    for i in range(n_domains):
        label = int(i % 5 < 2)  # 40% of domains are "phishing"
        tld = ("com", "org", "net", "co.uk", "xyz")[i % 5]
        for j in range(int(rng.integers(1, 8))):
            rows.append((f"https://s{j}.site{i}.{tld}/page{j}", label, "test"))
    return pd.DataFrame(rows, columns=["url", "label", "source"])


def test_split_strata_distinguish_class_source_and_deep_urls():
    frame = _frame(
        [
            ("https://a.example.com", 0),
            ("https://a.example.com/x", 0),
            ("http://b.example.net", 1),
            ("http://b.example.net/y?z=1", 1),
            ("http://c.example.net/", 1),  # a lone slash is still a bare homepage
        ]
    )
    codes = data.split_strata(frame)
    assert len(set(codes)) == 4
    assert codes[2] == codes[4]


def test_split_has_no_registered_domain_overlap():
    frame = _synthetic()
    split = data.split_by_domain(frame, seed=42)
    domains = frame["url"].map(registered_domain)
    seen = {name: set(domains[split == name]) for name in ("train", "validation", "test")}
    assert seen["train"].isdisjoint(seen["validation"])
    assert seen["train"].isdisjoint(seen["test"])
    assert seen["validation"].isdisjoint(seen["test"])
    assert all(seen.values())


def test_split_sizes_are_within_tolerance_of_70_15_15():
    frame = _synthetic()
    shares = data.split_by_domain(frame, seed=42).value_counts(normalize=True)
    assert shares["train"] == pytest.approx(0.70, abs=0.03)
    assert shares["validation"] == pytest.approx(0.15, abs=0.03)
    assert shares["test"] == pytest.approx(0.15, abs=0.03)


def test_split_keeps_the_class_balance_close_in_every_part():
    frame = _synthetic()
    split = data.split_by_domain(frame, seed=42)
    overall = frame["label"].mean()
    for name in ("train", "validation", "test"):
        assert frame.loc[split == name, "label"].mean() == pytest.approx(overall, abs=0.04)


def test_split_is_deterministic_for_a_seed_and_changes_with_it():
    frame = _synthetic()
    first = data.split_by_domain(frame, seed=42)
    again = data.split_by_domain(frame, seed=42)
    other = data.split_by_domain(frame, seed=43)
    assert first.equals(again)
    assert not first.equals(other)


# --------------------------------------------------------------------------------------------------
# the real prepared data (skipped until `phishguard data` has been run)
# --------------------------------------------------------------------------------------------------

needs_real_data = pytest.mark.skipif(
    not (config.PROCESSED_DIR / "test.csv").is_file(), reason="run `phishguard data` first"
)


@needs_real_data
def test_real_splits_share_no_registered_domain():
    domains = {name: set(data.load_split(name)["domain"]) for name in ("train", "validation", "test")}
    assert domains["test"].isdisjoint(domains["train"])
    assert domains["test"].isdisjoint(domains["validation"])
    assert domains["train"].isdisjoint(domains["validation"])


@needs_real_data
def test_real_split_sizes_and_labels():
    sizes = {name: len(data.load_split(name)) for name in ("train", "validation", "test")}
    total = sum(sizes.values())
    assert sizes["train"] / total == pytest.approx(0.70, abs=0.02)
    assert sizes["validation"] / total == pytest.approx(0.15, abs=0.02)
    assert sizes["test"] / total == pytest.approx(0.15, abs=0.02)
    for name in sizes:
        frame = data.load_split(name)
        assert set(frame["label"].unique()) == {0, 1}
        assert not frame["url"].duplicated().any()


@needs_real_data
def test_real_raw_files_match_their_pinned_hashes():
    for source in data.SOURCES:
        path = config.RAW_DIR / source.filename
        assert path.is_file(), f"missing raw file {source.filename}"
        assert source.sha256, f"{source.key} has no pinned hash"
        assert data.sha256_file(path) == source.sha256


@needs_real_data
def test_sources_md_records_url_licence_hash_and_size_for_every_source():
    text = config.SOURCES_MD.read_text(encoding="utf-8")
    for source in data.SOURCES:
        assert source.url in text
        assert source.licence in text
        assert source.sha256 in text
        assert str((config.RAW_DIR / source.filename).stat().st_size) in text.replace(",", "")


# --------------------------------------------------------------------------------------------------
# feature tables (cache next to the split files) and the feature summary
# --------------------------------------------------------------------------------------------------
from phishguard.features import FEATURE_NAMES  # noqa: E402


def _tiny_processed_dir(tmp_path, rows):
    frame = pd.DataFrame(rows, columns=["url", "label"]).assign(source="test")
    frame["domain"] = frame["url"].map(registered_domain)
    frame["split"] = "train"
    extra = frame.assign(split="validation"), frame.assign(split="test")
    data.save_splits(pd.concat([frame, *extra], ignore_index=True), tmp_path)
    return tmp_path


TINY_ROWS = [
    ("https://www.wikipedia.org/", 0),
    ("https://news.example.com/2023/a-long-story-about-something", 0),
    ("http://192.168.0.1/login", 1),
    ("http://paypal.com.secure-login.example.xyz/verify?id=1", 1),
]


def test_load_feature_frame_joins_the_split_with_its_features(tmp_path):
    processed = _tiny_processed_dir(tmp_path, TINY_ROWS)
    frame = data.load_feature_frame("train", processed)
    assert list(frame.columns) == ["url", "label", "source", "domain", "url_norm", "tld", *FEATURE_NAMES]
    assert frame["url"].tolist() == [row[0] for row in TINY_ROWS]
    assert frame["url_norm"].tolist()[0] == "wikipedia.org"
    assert frame["host_is_ip"].tolist() == [0.0, 0.0, 1.0, 0.0]
    assert frame["label"].tolist() == [0, 0, 1, 1]


def test_load_feature_frame_uses_its_cache_the_second_time(tmp_path, monkeypatch):
    processed = _tiny_processed_dir(tmp_path, TINY_ROWS)
    first = data.load_feature_frame("train", processed)
    assert len(list(processed.glob("features_train_*"))) == 2  # numeric matrix + text columns

    def explode(urls):
        raise AssertionError("features must come from the cache")

    monkeypatch.setattr(data, "build_feature_frame", explode)
    second = data.load_feature_frame("train", processed)
    pd.testing.assert_frame_equal(first, second)


def test_feature_cache_is_rebuilt_when_the_split_file_changes(tmp_path):
    processed = _tiny_processed_dir(tmp_path, TINY_ROWS)
    data.load_feature_frame("train", processed)
    before = {path.name for path in processed.glob("features_train_*")}
    _tiny_processed_dir(tmp_path, TINY_ROWS[:3])
    frame = data.load_feature_frame("train", processed)
    after = {path.name for path in processed.glob("features_train_*")}
    assert len(frame) == 3
    assert before.isdisjoint(after) and len(after) == 2  # stale cache files are removed


def test_feature_summary_counts_bad_values_and_compares_the_classes(tmp_path):
    processed = _tiny_processed_dir(tmp_path, TINY_ROWS)
    frame = data.load_feature_frame("train", processed)
    frame.loc[0, "url_length"] = np.nan
    frame.loc[1, "n_dots"] = np.inf
    summary = data.feature_summary(frame)
    by_name = {row["feature"]: row for row in summary["features"]}
    assert set(by_name) == set(FEATURE_NAMES)
    assert by_name["url_length"]["nan"] == 1 and by_name["n_dots"]["inf"] == 1
    assert summary["nan_total"] == 1 and summary["inf_total"] == 1
    ip = by_name["host_is_ip"]
    assert ip["nan"] == 0 and ip["inf"] == 0
    assert ip["phishing_mean"] == pytest.approx(0.5) and ip["legitimate_mean"] == 0.0
    assert ip["phishing_nonzero"] == pytest.approx(0.5)
    assert 0.0 <= ip["auc"] <= 1.0 and ip["auc"] == pytest.approx(0.75)
    assert summary["rows"] == 4 and summary["top_tlds"]


# --------------------------------------------------------------------------------------------------
# v1.1 sources: popularity list and blocks of the crawl index
# --------------------------------------------------------------------------------------------------
import gzip  # noqa: E402


def test_load_tranco_reads_rank_and_domain_from_the_zip(tmp_path):
    path = tmp_path / "tranco.zip"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("top-1m.csv", "1,google.com\n2,example.org\n3,bbc.co.uk\n")
    assert data.load_tranco(path) == {"google.com": 1, "example.org": 2, "bbc.co.uk": 3}


def test_load_tranco_rejects_an_archive_with_unexpected_content(tmp_path):
    path = tmp_path / "tranco.zip"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("a.csv", "1,google.com\n")
        archive.writestr("b.csv", "2,example.org\n")
    with pytest.raises(ValueError, match="one file"):
        data.load_tranco(path)


def _failing_range_fetch(url, start, length):
    raise AssertionError("the network must not be used when the block is already cached")


def test_read_block_downloads_once_and_then_uses_the_cache(tmp_path):
    payload = gzip.compress(b"com,example)/ 20261108000000 {}\n")
    calls = []

    def fetch(url, start, length):
        calls.append((url, start, length))
        return payload

    first = data.read_block("cdx-00001.gz", 100, len(payload), cache_dir=tmp_path, fetch=fetch)
    second = data.read_block("cdx-00001.gz", 100, len(payload), cache_dir=tmp_path, fetch=_failing_range_fetch)
    assert first == second == "com,example)/ 20261108000000 {}\n"
    assert calls == [(config.CRAWL_INDEX_URL + "cdx-00001.gz", 100, len(payload))]


def test_read_block_refuses_an_answer_that_is_not_the_requested_gzip_block(tmp_path):
    for answer in (b"<html>slow down</html>", gzip.compress(b"right format, wrong size")[:-3]):
        with pytest.raises(ValueError, match="block"):
            data.read_block("cdx-00001.gz", 0, 22, cache_dir=tmp_path, fetch=lambda url, start, length: answer)
    assert list(tmp_path.iterdir()) == []


@needs_real_data
def test_real_block_table_matches_its_pinned_hash_when_present():
    path = config.CRAWL_DIR / config.CRAWL_BLOCK_TABLE
    if not path.is_file():
        pytest.skip("the block table is only needed to rebuild the bundled snapshot")
    assert data.sha256_file(path) == config.CRAWL_BLOCK_TABLE_SHA256


def test_every_bundled_snapshot_file_is_pinned_and_unchanged():
    assert set(config.BUNDLED_FILES) == {config.BUNDLED_RANDOM_PAGES, config.BUNDLED_SIGNIN_PAGES}
    for name, digest in config.BUNDLED_FILES.items():
        assert data.sha256_file(config.BUNDLED_DIR / name) == digest, name


@needs_real_data
def test_sources_md_describes_the_crawl_snapshot_and_lists_its_files():
    text = config.SOURCES_MD.read_text(encoding="utf-8")
    assert config.CRAWL_ID in text and config.CRAWL_TERMS_URL in text and config.CRAWL_INDEX_URL in text
    for name, digest in config.BUNDLED_FILES.items():
        assert name in text and digest in text


@needs_real_data
def test_real_holdout_is_the_frozen_one_and_shares_no_domain_with_train_or_validation():
    from phishguard import holdout

    path = config.PROCESSED_DIR / holdout.HOLDOUT_FILENAME
    assert config.HOLDOUT_SHA256 and data.sha256_file(path) == config.HOLDOUT_SHA256
    frame = holdout.load_holdout()
    known = set(data.load_split("train")["domain"]) | set(data.load_split("validation")["domain"])
    assert not set(frame["domain"]) & known
    assert len(frame) == config.HOLDOUT_ROWS
    phishing_domains = set(frame.loc[frame["label"] == 1, "domain"])
    assert not phishing_domains & set(frame.loc[frame["label"] == 0, "domain"])


@needs_real_data
def test_sources_md_counts_the_files_derived_for_v11():
    import json

    text = config.SOURCES_MD.read_text(encoding="utf-8")
    for name in ("holdout", "train_additions"):
        report = json.loads((config.REPORTS_DIR / f"{name}.json").read_text(encoding="utf-8"))
        assert f"{name}.csv" in text and report["sha256"] in text
        assert f"{report['rows']:,} rows" in text


# --------------------------------------------------------------------------------------------------
# v1.1: feature tables know the list of widely used domains; additions and hold-out are tables too
# --------------------------------------------------------------------------------------------------
from phishguard import reputation  # noqa: E402

V11_ROWS = [
    ("https://github.com/login", 0),
    ("https://paypa1.com/login", 1),
    ("https://www.wikipedia.org/", 0),
    ("http://192.168.0.1/login", 1),
]
V11_LIST = reputation.PopularDomains(["github.com", "wikipedia.org"], sha256="a" * 64)


def test_feature_table_uses_the_list_it_is_given(tmp_path):
    processed = _tiny_processed_dir(tmp_path, V11_ROWS)
    with_list = data.load_feature_frame("train", processed, popular=V11_LIST)
    without = data.load_feature_frame("train", processed, popular=None)
    assert with_list["popular_main_1k"].tolist() == [1.0, 0.0, 1.0, 0.0]
    assert with_list["sign_in_words_unvouched"].tolist() == [0.0, 1.0, 0.0, 1.0]
    assert without["popular_main_1k"].tolist() == [0.0, 0.0, 0.0, 0.0]


def test_feature_cache_is_not_reused_for_another_list(tmp_path):
    processed = _tiny_processed_dir(tmp_path, V11_ROWS)
    data.load_feature_frame("train", processed, popular=V11_LIST)
    other = reputation.PopularDomains(["wikipedia.org"], sha256="b" * 64)
    assert data.load_feature_frame("train", processed, popular=other)["popular_main_1k"].tolist() == [0.0, 0.0, 1.0, 0.0]
    assert data.load_feature_frame("train", processed, popular=V11_LIST)["popular_main_1k"].tolist() == [1.0, 0.0, 1.0, 0.0]


def test_a_tiny_data_folder_gets_no_list_by_default(tmp_path):
    processed = _tiny_processed_dir(tmp_path, V11_ROWS)
    assert data.load_feature_frame("train", processed)["popular_main_1k"].sum() == 0.0


def test_additions_and_holdout_are_feature_tables_too_and_training_uses_the_additions(tmp_path):
    processed = _tiny_processed_dir(tmp_path, V11_ROWS)
    extra = pd.DataFrame({"url": ["https://www.wikipedia.org/w/login"], "label": [0], "source": ["signin_crawl"],
                          "domain": ["wikipedia.org"]})
    extra.to_csv(processed / "train_additions.csv", index=False, encoding="utf-8", lineterminator="\n")
    table = data.load_feature_frame("train_additions", processed, popular=V11_LIST)
    assert table["url"].tolist() == ["https://www.wikipedia.org/w/login"] and table["popular_main_1k"].tolist() == [1.0]
    training = data.load_training_frame(processed, popular=V11_LIST)
    assert len(training) == len(V11_ROWS) + 1 and training["url"].tolist()[-1] == "https://www.wikipedia.org/w/login"
    assert training.index.tolist() == list(range(5))
    with pytest.raises(ValueError, match="unknown table"):
        data.load_feature_frame("nonsense", processed)


def test_training_frame_without_additions_is_the_training_split(tmp_path):
    processed = _tiny_processed_dir(tmp_path, V11_ROWS)
    assert len(data.load_training_frame(processed, popular=None)) == len(V11_ROWS)


@needs_real_data
def test_real_reference_list_is_the_pinned_top_of_the_tranco_file():
    popular = reputation.load_reference()
    assert len(popular) == config.REFERENCE_TOP and popular.sha256 == config.REFERENCE_SHA256
    tranco = next(source for source in data.SOURCES if source.kind == "tranco")
    ranks = data.load_tranco(config.RAW_DIR / tranco.filename)
    for domain in ("google.com", "github.com", "paypal.com", "wikipedia.org"):
        assert popular.rank(domain) == ranks[domain] <= 1_000
    assert popular.rank("paypa1.com") is None
