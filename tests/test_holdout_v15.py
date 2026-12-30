"""The three evaluation sets of v1.5 (``docs/BRIEF_V1_5.md``, section 3).

E: hosts that CERT Polska first listed in December 2026, and December pages that no set has read.
S: ordinary sites and phishing under endings that are sold as domain names, in two halves.
M: domains that MetaMask added after the state that supplies training additions.

Tested here: where the material comes from, what it must stay clear of, that a name is on one side only,
and that a frozen set cannot change. The rules of the crawled pages are those of ``holdout.build_holdout``.
"""

from __future__ import annotations

import gzip
import json

import pandas as pd
import pytest

from phishguard import config, data, holdout, holdout_v15
from phishguard.features import registered_domain
from phishguard.integrity import sha256_file

OTHER_TABLES = ("train_additions", "train_additions_v12", "holdout", "holdout_v12", "holdout_v13", "holdout_v14", "holdout_v14_december", "longtail_august")
LISTS = ("phishing_links", "phishing_links_newer", "phishing_links_december")


def _gzip_csv(path, frame: pd.DataFrame) -> str:
    with gzip.open(path, "wt", encoding="utf-8", newline="") as handle:
        frame.to_csv(handle, index=False, lineterminator="\n")
    return sha256_file(path)


@pytest.fixture()
def environment(tmp_path, monkeypatch):
    raw, processed, bundled, reports = (tmp_path / name for name in ("raw", "processed", "bundled", "reports"))
    raw.mkdir()
    bundled.mkdir()
    splits = pd.DataFrame({"url": ["http://old.com/", "http://seen.org/", "http://tested.org/", "https://known.uk.com/"], "label": [0, 0, 0, 0],
                           "source": "phiusiil", "split": ["train", "validation", "test", "train"]})
    splits["domain"] = splits["url"].map(registered_domain)
    data.save_splits(splits, processed)
    for number, name in enumerate(OTHER_TABLES):
        frame = pd.DataFrame({"url": [f"https://site{number}.org/", f"http://bad{number}.top/"], "label": [0, 1], "source": "x"})
        frame["domain"] = frame["url"].map(registered_domain)
        frame.to_csv(processed / f"{name}.csv", index=False, encoding="utf-8", lineterminator="\n")
    empty = tmp_path / "empty.csv"
    pd.DataFrame({"url": [], "label": [], "category": [], "note": []}).to_csv(empty, index=False)
    for name in ("TARGETED_SETS", "TARGETED_SETS_V12", "TARGETED_SETS_V13"):
        monkeypatch.setattr(config, name, {})
    monkeypatch.setattr(config, "CHALLENGE_PATH", empty)

    names = {source.kind: source.filename for source in data.SOURCES}
    texts = {"phishing_links": "http://bad20.top/a\nhttp://shop1.ru.com/login\n", "phishing_links_newer": "http://bad21.top/\nhttp://shop2.ru.com/\n",
             "phishing_links_december": "http://bad22.top/x\nhttp://shop3.us.com/x?y=1\n"}
    for kind, text in texts.items():
        (raw / names[kind]).write_text(text, encoding="utf-8")
    november = ["bad23.top", "wallet0.xyz", "wallet1.xyz", "shop4.us.com"]
    december = [*november, *(f"wallet{n}.xyz" for n in range(2, 12)), "app.wallet0.xyz", "bad3.top", "bad30.top", "site30.org"]
    for kind, hosts in (("metamask", november), ("metamask_december", december)):
        (raw / names[kind]).write_text(json.dumps({"blacklist": hosts, "whitelist": ["fine.org"], "fuzzylist": []}), encoding="utf-8")

    listed = [(f"bad{n}.top", "2026-12-05") for n in range(41)]  # 0 to 7 in tables, 20 to 23 on other lists
    listed += [("login.bad31.top", "2026-12-06"), ("bad32.top", "2026-10-01"), ("shop5.uk.com", "2026-12-04"), ("site31.org", "2026-12-07"), ("late.top", "2026-12-07"), ("not a host", "2026-12-07")]
    cert = pd.DataFrame(sorted(listed), columns=["host", "listed"])
    pages = [(f"https://www.site{n}.org/", "root", 10) for n in range(40)] + [(f"https://thin{n}.org/", "root", 2) for n in range(5)]
    pages += [(f"https://item{n}.net/shop/{n}", "deep", 30) for n in range(12)] + [("https://tested.org/", "root", 50)]
    sold = [(f"https://firm{n}.uk.com/", "root", 9) for n in range(12)] + [("https://known.uk.com/", "root", 9), ("https://shop1.ru.com/", "root", 9), ("https://tiny.uk.com/", "root", 1)]
    digests = {config.BUNDLED_CERT_POLSKA: _gzip_csv(bundled / config.BUNDLED_CERT_POLSKA, cert)}
    for name, rows in ((config.BUNDLED_RANDOM_PAGES_V15, pages), (config.BUNDLED_SOLD_ENDINGS_V15, sold)):
        frame = pd.DataFrame(rows, columns=["url", "kind", "domain_pages"]).assign(timestamp="20261205000000", block=1)
        digests[name] = _gzip_csv(bundled / name, frame[["url", "kind", "timestamp", "domain_pages", "block"]])
    monkeypatch.setattr(config, "BUNDLED_FILES_V15", digests)
    for name, value in (("HOLDOUT_V15_PHISHING", 12), ("HOLDOUT_V15_HOME_PAGES", 20), ("HOLDOUT_V15_OTHER_PAGES", 5), ("METAMASK_DECEMBER_V15_ROWS", 6),
                        ("HOLDOUT_V15_SHA256", ""), ("SOLD_ENDINGS_V15_SHA256", ""), ("METAMASK_DECEMBER_V15_SHA256", "")):
        monkeypatch.setattr(config, name, value)
    return {"raw_dir": raw, "processed_dir": processed, "bundled_dir": bundled, "reports_dir": reports, "log": lambda text: None}


def _tables(environment) -> dict[str, pd.DataFrame]:
    holdout_v15.prepare_holdout_v15(**environment)
    return {name: pd.read_csv(environment["processed_dir"] / name) for name in holdout_v15.FILENAMES}


# --------------------------------------------------------------------------------------------------
# E
# --------------------------------------------------------------------------------------------------


def test_the_phishing_of_e_was_first_listed_in_december_and_is_on_no_other_list_or_table(environment):
    phishing = _tables(environment)[holdout_v15.FILENAME].query("label == 1")
    assert len(phishing) == 12 and set(phishing["source"]) == {"cert_polska"} and phishing["domain"].is_unique
    # 0 to 7 are in tables, 20 to 23 on another list, 30 on the MetaMask list, 32 was listed in October already
    assert set(phishing["domain"]) <= {f"bad{n}.top" for n in range(41)} - {f"bad{n}.top" for n in (*range(8), 20, 21, 22, 23, 30, 32)} | {"late.top", "uk.com", "site31.org"}


def test_every_row_of_the_phishing_part_is_a_bare_host_as_the_list_gives_it(environment):
    phishing = _tables(environment)[holdout_v15.FILENAME].query("label == 1")
    assert all(url.startswith("https://") and url.count("/") == 3 and url.endswith("/") for url in phishing["url"])


def test_the_ordinary_pages_of_e_are_on_no_list_and_in_no_table(environment):
    legitimate = _tables(environment)[holdout_v15.FILENAME].query("label == 0")
    assert len(legitimate) == 25 and set(legitimate["source"]) == {"commoncrawl"}
    assert not {f"site{n}.org" for n in (*range(8), 30, 31)} & set(legitimate["domain"])  # tables, MetaMask list, CERT list
    assert "tested.org" not in set(legitimate["domain"]) and not any(name.startswith("thin") for name in legitimate["domain"])


def test_a_pool_that_is_too_small_stops_the_build_instead_of_shrinking_the_set(environment, monkeypatch):
    monkeypatch.setattr(config, "HOLDOUT_V15_PHISHING", 60)
    with pytest.raises(ValueError, match="too small"):
        holdout_v15.prepare_holdout_v15(**environment)
    assert not (environment["processed_dir"] / holdout_v15.FILENAME).exists()


# --------------------------------------------------------------------------------------------------
# S
# --------------------------------------------------------------------------------------------------


def test_s_holds_one_bare_row_for_each_name_under_a_sold_ending(environment):
    table = _tables(environment)[holdout_v15.SOLD_FILENAME]
    names = table["name"]
    assert names.is_unique and all(name.split(".", 1)[1] in config.SOLD_ENDINGS for name in names)
    assert set(names[table["label"] == 0]) == {f"firm{n}.uk.com" for n in range(12)}  # known: training; shop1: a phishing list; tiny: one page
    assert set(names[table["label"] == 1]) == {"shop1.ru.com", "shop2.ru.com", "shop3.us.com", "shop4.us.com", "shop5.uk.com"}
    assert all(url == f"https://{name}/" for url, name in zip(table["url"], names, strict=True))


def test_the_half_of_a_name_depends_on_nothing_but_the_name(environment):
    table = _tables(environment)[holdout_v15.SOLD_FILENAME]
    assert set(table["half"]) == {"development", "frozen"}
    assert all(half == holdout_v15.half_of(name) for half, name in zip(table["half"], table["name"], strict=True))
    many = [holdout_v15.half_of(f"name{n}.uk.com") for n in range(2000)]
    assert 900 < many.count("frozen") < 1100


# --------------------------------------------------------------------------------------------------
# M
# --------------------------------------------------------------------------------------------------


def test_m_holds_only_domains_that_the_training_state_of_the_list_did_not_have(environment):
    tables = _tables(environment)
    table = tables[holdout_v15.METAMASK_FILENAME]
    assert len(table) == 6 and set(table["label"]) == {1} and table["domain"].is_unique
    assert set(table["domain"]) <= {f"wallet{n}.xyz" for n in range(2, 12)}  # bad3: a table, bad30: the CERT list, app.wallet0: an old domain
    assert not set(table["domain"]) & set(tables[holdout_v15.FILENAME]["domain"])


# --------------------------------------------------------------------------------------------------
# frozen
# --------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("missing", OTHER_TABLES)
def test_without_a_table_that_they_have_to_avoid_the_sets_are_not_built(environment, missing):
    (environment["processed_dir"] / f"{missing}.csv").unlink()
    with pytest.raises(FileNotFoundError, match=missing):
        holdout_v15.prepare_holdout_v15(**environment)
    assert not (environment["processed_dir"] / holdout_v15.FILENAME).exists()


def test_the_sets_are_reproducible_and_the_report_says_what_they_are(environment):
    first, again = holdout_v15.prepare_holdout_v15(**environment), holdout_v15.prepare_holdout_v15(**environment)
    assert first == again
    report = json.loads((environment["reports_dir"] / holdout_v15.REPORT).read_text(encoding="utf-8"))
    for name in holdout_v15.FILENAMES:
        assert report["files"][name]["sha256"] == sha256_file(environment["processed_dir"] / name)
    assert report["phishing_first_listed_from"] == config.HOLDOUT_V15_FROM and report["crawl"] == config.HOLDOUT_DECEMBER_CRAWL_ID


@pytest.mark.parametrize("name", ["HOLDOUT_V15_SHA256", "SOLD_ENDINGS_V15_SHA256", "METAMASK_DECEMBER_V15_SHA256"])
def test_a_set_that_differs_from_the_frozen_one_is_refused_and_no_file_changes(environment, monkeypatch, name):
    holdout_v15.prepare_holdout_v15(**environment)
    before = {file: (environment["processed_dir"] / file).read_bytes() for file in holdout_v15.FILENAMES}
    monkeypatch.setattr(config, name, "0" * 64)
    with pytest.raises(data.HashMismatchError, match="frozen"):
        holdout_v15.prepare_holdout_v15(**environment)
    assert before == {file: (environment["processed_dir"] / file).read_bytes() for file in holdout_v15.FILENAMES}
    assert not list(environment["processed_dir"].glob("*.partial"))


def test_the_material_is_pinned():
    for name, digest in config.BUNDLED_FILES_V15.items():
        assert len(digest) == 64 and sha256_file(config.BUNDLED_DIR / name) == digest, name
    kinds = {source.kind: source for source in data.SOURCES}
    assert config.METAMASK_COMMIT in kinds["metamask"].url and config.METAMASK_DECEMBER_COMMIT in kinds["metamask_december"].url
    assert config.METAMASK_COMMIT != config.METAMASK_DECEMBER_COMMIT


def test_a_sold_ending_is_a_documented_one_and_no_giveaway():
    assert {"uk.com", "us.com", "eu.com", "gb.net", "de.com", "co.com", "com.ru"} <= config.SOLD_ENDINGS
    assert not {"eu.org", "pp.ua", "workers.dev", "github.io", "web.app", "16-b.it"} & config.SOLD_ENDINGS
    assert sum(map(len, config.SOLD_ENDING_GROUPS.values())) == len(config.SOLD_ENDINGS)  # no ending has two owners


needs_real_sets = pytest.mark.skipif(not (config.PROCESSED_DIR / "holdout_v15.csv").is_file(), reason="run scripts/build_holdout_v15.py first")


@needs_real_sets
def test_the_real_sets_are_the_frozen_ones_and_share_no_domain_with_any_table():
    pins = {holdout_v15.FILENAME: config.HOLDOUT_V15_SHA256, holdout_v15.SOLD_FILENAME: config.SOLD_ENDINGS_V15_SHA256, holdout_v15.METAMASK_FILENAME: config.METAMASK_DECEMBER_V15_SHA256}
    for name, digest in pins.items():
        assert digest and sha256_file(config.PROCESSED_DIR / name) == digest, name
    e = holdout.load_holdout(filename=holdout_v15.FILENAME)
    m = pd.read_csv(config.PROCESSED_DIR / holdout_v15.METAMASK_FILENAME)
    assert len(e) == config.HOLDOUT_V15_PHISHING + config.HOLDOUT_V15_HOME_PAGES + config.HOLDOUT_V15_OTHER_PAGES
    for name in (*config.SPLIT_NAMES, *OTHER_TABLES):
        taken = set(data.load_table(name)["domain"])
        assert not taken & set(e["domain"]) and not taken & set(m["domain"]), name
    assert int(e.groupby("domain")["label"].nunique().max()) == 1 and not set(e["domain"]) & set(m["domain"])
    pages = holdout.load_bundled(config.BUNDLED_RANDOM_PAGES_V15)
    assert pages["timestamp"].str.startswith("202612").all() and set(e.loc[e["label"] == 0, "url"]) <= set(pages["url"])
