"""Set G of v1.7 (docs/BRIEF_V1_7.md, section 3): the reserve of December phishing, ordinary home pages of random
December blocks, and ordinary sites under the 143 endings."""

from __future__ import annotations

import json

import pandas as pd
import pytest

from phishguard import config, data, holdout, holdout_v15, holdout_v16, holdout_v17
from phishguard.integrity import sha256_file


def _cert() -> pd.DataFrame:
    rows = [("a.example.xyz", "2026-12-03"), ("b.example.xyz", "2026-12-05"),  # one registered domain, two hosts
            ("shop-new.top", "2026-12-10"), ("old.top", "2026-11-20"), ("old.top", "2026-12-02"),  # first listed in November
            ("in-e.xyz", "2026-12-04"), ("other-list.xyz", "2026-12-04"), ("fresh.pl", "2026-12-21")]
    frame = pd.DataFrame(rows, columns=["host", "listed"])
    frame["domain"] = frame["host"].map(holdout_v15.host_registered_domain)
    frame["first"] = frame.groupby("domain")["listed"].transform("min")
    return frame


def test_the_phishing_part_is_every_free_domain_first_listed_in_december_one_host_each():
    frame = holdout_v17.build_phishing(_cert(), {"in-e.xyz", "other-list.xyz"}, seed=1)
    assert sorted(frame["domain"]) == ["example.xyz", "fresh.pl", "shop-new.top"]
    assert set(frame["label"]) == {1} and set(frame["part"]) == {"phishing"} and set(frame["source"]) == {"cert_polska"}
    assert all(url == f"https://{holdout_v17.parse_url(url).host}/" for url in frame["url"])
    assert frame.equals(holdout_v17.build_phishing(_cert(), {"in-e.xyz", "other-list.xyz"}, seed=1))


def _pages() -> pd.DataFrame:
    rows = [("https://www.garden.com/", "root"), ("https://garden.com/about", "deep"), ("https://blog.garden.com/", "root"),
            ("https://listed.net/", "root"), ("https://table.org/", "root"), ("https://cafe.xyz/", "root"), ("https://museum.de/", "root")]
    return pd.DataFrame([(url, kind, "20261205000000", "3", "7") for url, kind in rows], columns=["url", "kind", "timestamp", "domain_pages", "block"])


def test_ordinary_pages_are_root_pages_of_free_domains_one_each_and_a_pool_too_small_stops_the_build():
    frame = holdout_v17.build_pages(_pages(), {"listed.net", "table.org"}, 3, seed=1)
    assert len(frame) == 3 and frame["domain"].is_unique and set(frame["domain"]) <= {"garden.com", "cafe.xyz", "museum.de"}
    assert set(frame["label"]) == {0} and set(frame["part"]) == {"pages"} and not frame["url"].str.contains("about").any()
    assert frame.equals(holdout_v17.build_pages(_pages(), {"listed.net", "table.org"}, 3, seed=1))
    with pytest.raises(ValueError, match="too few"):
        holdout_v17.build_pages(_pages(), {"listed.net", "table.org"}, 4, seed=1)


def _sites() -> pd.DataFrame:
    rows = [("xyz", "cafe.xyz", "https://cafe.xyz/", "home"), ("top", "deep.top", "https://deep.top/news/1", "deep"),
            ("top", "kiosk.top", "https://www.kiosk.top/", "home"), ("cn", "listed.cn", "https://listed.cn/", "home"),
            ("my.id", "store.my.id", "https://store.my.id/", "home")]
    return pd.DataFrame([(*row, "20261205000000", "4", "9") for row in rows], columns=["ending", "name", "url", "kind", "timestamp", "domain_pages", "block"])


def test_sites_under_the_endings_are_every_free_home_page_or_a_given_number_of_them():
    assert holdout_v17.ENDINGS is None  # the 300 blocks give fewer home pages than were hoped for: all of them are taken
    frame = holdout_v17.build_endings(_sites(), {"listed.cn"}, None, seed=1)
    assert sorted(frame["domain"]) == ["cafe.xyz", "kiosk.top", "store.my.id"]
    assert len(holdout_v17.build_endings(_sites(), {"listed.cn"}, 2, seed=1)) == 2
    assert set(frame["label"]) == {0} and set(frame["part"]) == {"endings"}
    with pytest.raises(ValueError, match="too few"):
        holdout_v17.build_endings(_sites(), {"listed.cn"}, 4, seed=1)


@pytest.fixture
def inputs(monkeypatch, tmp_path):
    monkeypatch.setattr(holdout_v17, "known_domains", lambda processed_dir, bundled_dir=None: {"in-e.xyz", "table.org"})
    monkeypatch.setattr(holdout_v15, "load_cert_polska", lambda bundled_dir=None: _cert())
    monkeypatch.setattr(holdout_v16, "other_lists", lambda raw_dir: {"other-list.xyz", "listed.net", "listed.cn"})
    bundled = {holdout_v17.PAGES_FILE: _pages(), holdout_v17.SITES_FILE: _sites()}
    monkeypatch.setattr(holdout, "load_bundled", lambda name, bundled_dir=None: bundled[name].copy())
    monkeypatch.setattr(holdout_v17, "PAGES", 2)
    monkeypatch.setattr(holdout_v17, "SHA256", "")
    return {"raw_dir": tmp_path / "raw", "processed_dir": tmp_path / "processed", "reports_dir": tmp_path / "reports", "log": lambda text: None}


def test_g_is_written_with_its_report_and_shares_no_domain_between_its_parts(inputs):
    report = holdout_v17.prepare_holdout_v17(**inputs)
    frame = pd.read_csv(inputs["processed_dir"] / holdout_v17.FILENAME)
    assert list(frame.columns) == ["url", "label", "source", "domain", "part"]
    parts = {part: set(rows["domain"]) for part, rows in frame.groupby("part")}
    assert len(parts["phishing"]) == 3 and len(parts["pages"]) == 2
    assert parts["endings"] == {"cafe.xyz", "kiosk.top", "store.my.id"} - parts["pages"]  # every free home page that the pages did not take
    assert frame["domain"].is_unique and report["sha256"] == sha256_file(inputs["processed_dir"] / holdout_v17.FILENAME)
    assert json.loads((inputs["reports_dir"] / holdout_v17.REPORT).read_text(encoding="utf-8")) == report
    assert holdout_v17.prepare_holdout_v17(**inputs) == report  # the same inputs give the same bytes


def test_a_set_that_differs_from_the_frozen_one_is_refused_and_no_file_changes(inputs, monkeypatch):
    holdout_v17.prepare_holdout_v17(**inputs)
    before = (inputs["processed_dir"] / holdout_v17.FILENAME).read_bytes()
    monkeypatch.setattr(holdout_v17, "SHA256", "0" * 64)
    with pytest.raises(data.HashMismatchError, match="frozen"):
        holdout_v17.prepare_holdout_v17(**inputs)
    assert (inputs["processed_dir"] / holdout_v17.FILENAME).read_bytes() == before


def test_g_avoids_every_table_and_set_that_exists_before_it():
    assert {"holdout_v15", "holdout_v16", "distrusted_endings_v16", "lure_names_v16", "metamask_december_v15", "train_additions_v15"} <= set(holdout_v17.EARLIER_TABLES)
    assert "train_additions_v16" not in holdout_v17.EARLIER_TABLES  # a build does not make it (D-141)


def test_the_material_of_g_is_pinned_and_read_only_through_its_pin():
    assert set(config.BUNDLED_FILES_V17) == {holdout_v17.PAGES_FILE, holdout_v17.SITES_FILE}
    for name, digest in config.BUNDLED_FILES_V17.items():
        assert len(digest) == 64 and sha256_file(config.BUNDLED_DIR / name) == digest, name
    assert len(holdout.load_bundled(holdout_v17.SITES_FILE)) == 2_393


@pytest.mark.skipif(not (config.PROCESSED_DIR / holdout_v17.FILENAME).is_file(), reason="run `phishguard data` first")
def test_the_real_g_is_the_frozen_one_and_shares_no_domain_with_any_table():
    assert holdout_v17.SHA256 and sha256_file(config.PROCESSED_DIR / holdout_v17.FILENAME) == holdout_v17.SHA256
    g = data.load_table("holdout_v17")
    assert g.groupby("part").size().to_dict() == {"endings": 1_278, "pages": 6_000, "phishing": 6_053}
    for name in (*config.SPLIT_NAMES, *holdout_v17.EARLIER_TABLES):
        assert not set(data.load_table(name)["domain"]) & set(g["domain"]), name
