"""The December set of v1.4 (amendment 1 of ``docs/BRIEF_V1_4.md``): the independent judge.

The first hold-out of v1.4 shares its crawl month and most of its phishing source with the training
additions. This one shares neither: legitimate pages of the crawl of December 2026, phishing of the
December state of the newer list on registered domains that the older list does not name. The rules
of the rows are those of ``holdout.build_holdout`` (``test_holdout.py``); tested here is where the
material comes from, what it must stay clear of, how the phishing part is sized, and that a frozen
set cannot change.
"""

from __future__ import annotations

import gzip
import json

import pandas as pd
import pytest

from phishguard import config, data, holdout, holdout_december, holdout_v14
from phishguard.features import parse_url, registered_domain
from phishguard.integrity import sha256_file

DECEMBER = "CC-MAIN-2026-51"
OTHER_TABLES = ("train_additions", "train_additions_v12", "holdout", "holdout_v12", "holdout_v13", "holdout_v14")


def _table(path, legitimate: list[str], phishing: list[str]) -> None:
    urls = legitimate + phishing
    frame = pd.DataFrame({"url": urls, "label": [0] * len(legitimate) + [1] * len(phishing), "source": "x"})
    frame["domain"] = frame["url"].map(registered_domain)
    frame.to_csv(path, index=False, encoding="utf-8", lineterminator="\n")


@pytest.fixture()
def environment(tmp_path, monkeypatch):
    raw, processed, bundled, reports = (tmp_path / name for name in ("raw", "processed", "bundled", "reports"))
    raw.mkdir()
    bundled.mkdir()
    # validation: 4 phishing rows, 3 of them bare -> the mix of the phishing part is three to one
    splits = pd.DataFrame(
        {
            "url": ["http://old.com/", "http://seen.org/", "http://b1.top/", "http://b2.top/", "http://b3.top/", "http://b4.top/x", "http://tested.org/"],
            "label": [0, 0, 1, 1, 1, 1, 0], "source": "phiusiil",
            "split": ["train", "validation", "validation", "validation", "validation", "validation", "test"],
        }
    )
    splits["domain"] = splits["url"].map(registered_domain)
    data.save_splits(splits, processed)
    for number, name in enumerate(OTHER_TABLES):  # every table owns one crawled site and one phishing domain
        _table(processed / f"{name}.csv", [f"https://site{number}.org/"], [f"http://fresh{number}.top/"])
    targeted, empty = tmp_path / "targeted.csv", tmp_path / "empty.csv"
    pd.DataFrame({"url": ["https://www.site6.org/login", "http://fresh6.top/"], "label": ["legitimate", "phishing"], "category": "x", "note": "x"}).to_csv(targeted, index=False)
    pd.DataFrame({"url": [], "label": [], "category": [], "note": []}).to_csv(empty, index=False)
    monkeypatch.setattr(config, "TARGETED_SETS", {"one": targeted})
    monkeypatch.setattr(config, "TARGETED_SETS_V12", {})
    monkeypatch.setattr(config, "TARGETED_SETS_V13", {})
    monkeypatch.setattr(config, "CHALLENGE_PATH", empty)

    names = {source.kind: source.filename for source in data.SOURCES}
    (raw / names["phishing_links"]).write_text("http://stale1.top/a\nhttp://stale2.top/\ngarbage line\n", encoding="utf-8")
    (raw / names["phishing_links_newer"]).write_text("".join(f"http://fresh{n}.top/old\n" for n in range(12)), encoding="utf-8")
    december = [f"http://fresh{n}.top/" for n in range(16)] + [f"http://fresh{n}.top/login?id={n}" for n in range(16)]
    december += ["http://stale1.top/new-page", "http://old.com/login", "http://site20.org/phish", "not a url"]
    (raw / names["phishing_links_december"]).write_text("\n".join(december) + "\n", encoding="utf-8")
    rows = [(f"https://www.site{n}.org/", "root", 10) for n in range(40)] + [(f"https://thin{n}.org/", "root", 2) for n in range(5)]
    rows += [(f"https://shop{n}.net/item/{n}", "deep", 30) for n in range(20)] + [("https://stale2.top/", "root", 50), ("https://tested.org/", "root", 50)]
    pages = pd.DataFrame(rows, columns=["url", "kind", "domain_pages"]).assign(timestamp="20261205000000", block=1)
    bundle = bundled / config.BUNDLED_RANDOM_PAGES_DECEMBER
    with gzip.open(bundle, "wt", encoding="utf-8", newline="") as handle:
        pages[["url", "kind", "timestamp", "domain_pages", "block"]].to_csv(handle, index=False, lineterminator="\n")
    monkeypatch.setattr(config, "BUNDLED_FILES_V14", {config.BUNDLED_RANDOM_PAGES_DECEMBER: sha256_file(bundle)})
    monkeypatch.setattr(config, "HOLDOUT_DECEMBER_HOME_PAGES", 20)
    monkeypatch.setattr(config, "HOLDOUT_DECEMBER_OTHER_PAGES", 5)
    monkeypatch.setattr(config, "HOLDOUT_DECEMBER_SHA256", "")
    return {"raw_dir": raw, "processed_dir": processed, "bundled_dir": bundled, "reports_dir": reports, "log": lambda text: None}


def _built(environment) -> pd.DataFrame:
    holdout_december.prepare_holdout_december(**environment)
    return holdout.load_holdout(environment["processed_dir"], holdout_december.FILENAME)


# --------------------------------------------------------------------------------------------------
# where the material comes from
# --------------------------------------------------------------------------------------------------


def test_december_is_a_pinned_crawl_that_only_this_set_uses():
    assert config.HOLDOUT_DECEMBER_CRAWL_ID == DECEMBER and len(config.CRAWL_BLOCK_TABLES[DECEMBER]) == 64
    assert DECEMBER not in {config.CRAWL_ID, config.HOLDOUT_V12_CRAWL_ID, config.HOLDOUT_V13_CRAWL_ID, config.TRAINING_V13_CRAWL_ID}
    assert DECEMBER in config.BUNDLED_RANDOM_PAGES_DECEMBER
    for name, digest in config.BUNDLED_FILES_V14.items():
        assert sha256_file(config.BUNDLED_DIR / name) == digest, name


def test_the_december_state_of_the_phishing_list_is_pinned_to_a_commit_of_its_own():
    sources = [source for source in data.SOURCES if source.kind == "phishing_links_december"]
    assert len(sources) == 1 and len(sources[0].sha256) == 64
    assert config.PHISHING_DATABASE_DECEMBER_COMMIT in sources[0].url and config.PHISHING_DATABASE_NEWER_PATH in sources[0].url
    assert config.PHISHING_DATABASE_DECEMBER_COMMIT != config.PHISHING_DATABASE_COMMIT


def test_phishing_comes_from_domains_that_the_older_list_and_every_table_do_not_have(environment):
    phishing = _built(environment).query("label == 1")
    assert set(phishing["domain"]) <= {f"fresh{n}.top" for n in range(7, 16)}  # 0 to 5 are in tables, 6 in a targeted set
    assert "stale1.top" not in set(phishing["domain"])


def test_legitimate_pages_stay_clear_of_every_table_set_and_phishing_list(environment):
    legitimate = _built(environment).query("label == 0")
    assert set(legitimate["source"]) == {"commoncrawl"}  # no news: its domains are used up
    homes = {domain for domain in legitimate["domain"] if domain.startswith("site")}
    assert not homes & {f"site{n}.org" for n in (*range(7), 20)}  # 0 to 5 tables, 6 targeted, 20 in the phishing list
    assert not {"tested.org", "stale2.top"} & set(legitimate["domain"])
    assert not any(domain.startswith("thin") for domain in legitimate["domain"])


@pytest.mark.parametrize("missing", [f"{name}.csv" for name in OTHER_TABLES])
def test_without_a_table_that_it_has_to_avoid_it_is_not_built(environment, missing):
    (environment["processed_dir"] / missing).unlink()
    with pytest.raises(FileNotFoundError, match=missing.removesuffix(".csv")):
        holdout_december.prepare_holdout_december(**environment)
    assert not (environment["processed_dir"] / holdout_december.FILENAME).exists()


# --------------------------------------------------------------------------------------------------
# how large it is
# --------------------------------------------------------------------------------------------------


def test_the_legitimate_part_is_fixed_and_the_phishing_part_is_as_large_as_its_bare_links_allow(environment):
    frame = _built(environment)
    deep = frame["url"].map(lambda url: data._is_deep(parse_url(url)))
    assert int(((frame["label"] == 0) & ~deep).sum()) == 20 and int(((frame["label"] == 0) & deep).sum()) == 5
    # nine domains are left, so nine bare links; at three bare to one other that carries three others
    assert int(((frame["label"] == 1) & ~deep).sum()) == 9 and int(((frame["label"] == 1) & deep).sum()) == 3


@pytest.mark.parametrize(("bare", "share", "expected"), [(9, 0.75, 12), (1084, 0.7574, 1431), (10_000, 0.7574, 4432), (0, 0.75, 0), (3, 1.0, 3)])
def test_the_number_of_phishing_rows_keeps_the_mix_and_never_exceeds_an_ordinary_hold_out(bare, share, expected):
    rows = holdout_december.phishing_rows(bare, share)
    assert rows == expected and int(rows * share + 0.5) <= bare


def test_too_few_legitimate_pages_stop_the_build_instead_of_shrinking_the_set(environment, monkeypatch):
    monkeypatch.setattr(config, "HOLDOUT_DECEMBER_HOME_PAGES", 35)
    with pytest.raises(ValueError, match="legitimate"):
        holdout_december.prepare_holdout_december(**environment)
    assert not (environment["processed_dir"] / holdout_december.FILENAME).exists()


# --------------------------------------------------------------------------------------------------
# frozen
# --------------------------------------------------------------------------------------------------


def test_it_is_reproducible_and_says_what_it_is(environment):
    first = holdout_december.prepare_holdout_december(**environment)
    again = holdout_december.prepare_holdout_december(**environment)
    path = environment["processed_dir"] / holdout_december.FILENAME
    assert first["sha256"] == again["sha256"] == sha256_file(path)
    report = json.loads((environment["reports_dir"] / holdout_december.REPORT).read_text(encoding="utf-8"))
    assert report["sha256"] == first["sha256"] and report["crawl"] == DECEMBER
    assert report["excluded_domains_of_existing_tables_and_sets"] >= 14 and report["excluded_domains_of_the_older_phishing_file"] == 2
    frame = holdout.load_holdout(environment["processed_dir"], holdout_december.FILENAME)
    expected = frame["domain"].isin([f"fresh{n}.top" for n in range(12, 16)]).to_numpy()  # October knew 0 to 11
    assert holdout_december.new_since_october(frame, environment["raw_dir"]).tolist() == expected.tolist()
    assert report["phishing_rows_first_listed_after_october"] == int(expected.sum()) >= 4


def test_a_set_that_differs_from_the_frozen_one_is_refused_and_the_file_on_disk_stays(environment, monkeypatch):
    holdout_december.prepare_holdout_december(**environment)
    path = environment["processed_dir"] / holdout_december.FILENAME
    before = path.read_bytes()
    monkeypatch.setattr(config, "HOLDOUT_DECEMBER_SHA256", "0" * 64)
    with pytest.raises(data.HashMismatchError, match="frozen"):
        holdout_december.prepare_holdout_december(**environment)
    assert path.read_bytes() == before


needs_real_set = pytest.mark.skipif(not (config.PROCESSED_DIR / holdout_december.FILENAME).is_file(), reason="run scripts/build_holdout_december.py first")


@needs_real_set
def test_the_real_set_is_the_frozen_one_and_shares_no_domain_with_anything():
    assert config.HOLDOUT_DECEMBER_SHA256, "the December set must be frozen before any v1.4 model exists"
    assert sha256_file(config.PROCESSED_DIR / holdout_december.FILENAME) == config.HOLDOUT_DECEMBER_SHA256
    frame = holdout.load_holdout(filename=holdout_december.FILENAME)
    domains = set(frame["domain"])
    for name in (*config.SPLIT_NAMES, *OTHER_TABLES):
        assert not domains & set(data.load_table(name)["domain"]), name
    assert not domains & holdout_v14._set_domains()
    assert int(frame.groupby("domain")["label"].nunique().max()) == 1


@needs_real_set
def test_the_real_set_is_independent_of_what_the_training_additions_are_made_of():
    frame = holdout.load_holdout(filename=holdout_december.FILENAME)
    names = {source.kind: source.filename for source in data.SOURCES}
    older = holdout.registered_domains_of(holdout.read_lines(config.RAW_DIR / names["phishing_links"]))
    assert not set(frame["domain"]) & older  # 4,367 of the 4,432 phishing rows of holdout_v14 are on such domains
    pages = holdout.load_bundled(config.BUNDLED_RANDOM_PAGES_DECEMBER)
    assert pages["timestamp"].str.startswith("202612").all()
    assert set(frame.loc[frame["label"] == 0, "url"]) <= set(pages["url"])
