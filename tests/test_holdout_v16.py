"""The evaluation sets of v1.6 (``docs/BRIEF_V1_6.md``, section 3) and its training additions.

F: the December domains of CERT Polska that no version has scored, and December pages that no version has read.
N: ordinary sites under distrusted endings that two crawls have seen, for development and for judging. A whole block of
the crawl index has one role.
L: invented lure names, each bare and with the pages of real ordinary sites behind it.
The additions: under distrusted endings, ordinary sites of the training part of N's material, ordinary sites named in
other alphabets, and phishing domains of a list no version has read, in amounts that follow a rule for every ending.

Tested here: where the rows come from, what they must stay clear of, that a site has one role only, and that a frozen
set cannot change.
"""

from __future__ import annotations

import gzip
import json

import pandas as pd
import pytest

from phishguard import additions_v16, config, data, holdout, holdout_v15, holdout_v16, idn
from phishguard.features import host_registered_domain, parse_url, registered_domain
from phishguard.integrity import sha256_file

OTHER_TABLES = (*holdout_v15.EARLIER_TABLES, "holdout_v15", "metamask_december_v15", "train_additions_v15")
#: Names in Cyrillic letters as they are sent, by code point.
FOREIGN = [idn.to_wire("".join(map(chr, (0x43C, 0x438, 0x440, 0x430 + n))) + ".xyz") for n in range(8)]


def _gzip_csv(path, frame: pd.DataFrame) -> str:
    with gzip.open(path, "wt", encoding="utf-8", newline="") as handle:
        frame.to_csv(handle, index=False, lineterminator="\n")
    return sha256_file(path)


@pytest.fixture()
def environment(tmp_path, monkeypatch):
    raw, processed, bundled, reports = (tmp_path / name for name in ("raw", "processed", "bundled", "reports"))
    raw.mkdir()
    bundled.mkdir()
    splits = pd.DataFrame({"url": ["http://old.com/", "http://seen.org/", "http://tested.org/", "https://known.xyz/", "https://oldtrap0.xyz/a", "https://oldtrap1.xyz/b"],
                           "label": [0, 0, 0, 0, 1, 1], "source": "phiusiil", "split": ["train", "validation", "test", "train", "train", "train"]})
    splits["domain"] = splits["url"].map(registered_domain)
    data.save_splits(splits, processed)
    for number, name in enumerate(OTHER_TABLES):
        frame = pd.DataFrame({"url": [f"https://site{number}.org/", f"http://bad{number}.top/"], "label": [0, 1], "source": "x"})
        frame["domain"] = frame["url"].map(registered_domain)
        frame.to_csv(processed / f"{name}.csv", index=False, encoding="utf-8", lineterminator="\n")
    sold = pd.DataFrame({"url": ["https://firm1.uk.com/"], "label": [0], "source": ["commoncrawl"], "name": ["firm1.uk.com"], "half": ["frozen"]})
    sold.to_csv(processed / holdout_v15.SOLD_FILENAME, index=False, encoding="utf-8", lineterminator="\n")
    empty = tmp_path / "empty.csv"
    pd.DataFrame({"url": [], "label": [], "category": [], "note": []}).to_csv(empty, index=False)
    for name in ("TARGETED_SETS", "TARGETED_SETS_V12", "TARGETED_SETS_V13"):
        monkeypatch.setattr(config, name, {})
    monkeypatch.setattr(config, "CHALLENGE_PATH", empty)

    names = {source.kind: source.filename for source in data.SOURCES}
    texts = {"phishing_links": "http://bad20.top/a\n", "phishing_links_newer": "http://bad21.top/\n", "phishing_links_december": "http://bad22.top/x\nhttps://seller1.xyz/pay\n",
             "phishing_domains": "\n".join([*(f"www.trap{n}.xyz" for n in range(40)), *(f"www.plain{n}.com" for n in range(9)), "bad24.top", "bad31.top", "seller2.xyz", "firm1.uk.com", "old.com", "famous0brand.com", "1.2.3.4", "not a host"]) + "\n"}
    for kind, text in texts.items():
        (raw / names[kind]).write_text(text, encoding="utf-8")
    for kind, hosts in (("metamask", ["bad23.top", "wallet0.xyz"]), ("metamask_december", ["bad23.top", "wallet0.xyz", "seller3.xyz"])):
        (raw / names[kind]).write_text(json.dumps({"blacklist": hosts}), encoding="utf-8")
    ranks = {f"famous{chr(97 + n)}brandwood.com": n + 1 for n in range(26)} | {"famous0brand.com": 30}
    monkeypatch.setattr(data, "load_tranco", lambda path: ranks)

    listed = [(f"bad{n}.top", "2026-12-05") for n in range(60)] + [("bad60.top", "2026-10-01"), ("seller4.xyz", "2026-08-01"), ("trap39.xyz", "2026-07-01"), (FOREIGN[7], "2026-07-01")]
    cert = pd.DataFrame(sorted(listed), columns=["host", "listed"])
    pages = [(f"https://www.site{n}.org/", "root", 10) for n in range(50)] + [(f"https://item{n}.net/shop/article-{n}.html", "deep", 30) for n in range(30)]
    sites = [("xyz", f"seller{n}.xyz", f"https://www.seller{n}.xyz/", "home", "20261205000000", 4, 7 + n % 6, f"https://seller{n}.xyz/", "home", "20261010000000", 3) for n in range(300)]
    sites += [("xyz", "known.xyz", "https://known.xyz/", "home", "20261205000000", 9, 7, "https://known.xyz/", "home", "20261010000000", 9),
              ("top", "thin.top", "https://thin.top/", "home", "20261205000000", 1, 7, "https://thin.top/", "home", "20261010000000", 1)]
    more = [("xyz", f"extra{n}.xyz", f"https://www.extra{n}.xyz/", "home", "20261205000000", 4, 40 + n % 3, f"https://extra{n}.xyz/", "home", "20261010000000", 3) for n in range(20)]
    more += [("xyz", "seller5.xyz", "https://seller5.xyz/", "home", "20261205000000", 9, 41, "https://seller5.xyz/", "home", "20261010000000", 9)]
    columns = ["ending", "name", "url", "kind", "timestamp", "domain_pages", "block", "october_url", "october_kind", "october_timestamp", "october_pages"]
    digests = {config.BUNDLED_DISTRUSTED_MORE_V16: _gzip_csv(bundled / config.BUNDLED_DISTRUSTED_MORE_V16, pd.DataFrame(more, columns=columns))}
    foreign = [(f"http://www.{name}/", "root", 9) for name in FOREIGN[:5] + FOREIGN[7:]] + [(f"http://{name}/novosti/1.html", "deep", 9) for name in FOREIGN[:6]]
    foreign += [(f"http://{FOREIGN[6]}/", "root", 4), (f"http://{FOREIGN[0].replace('.xyz', '.org')}/", "root", 9)]
    crawled = [(f"https://read{n}.org/{page}", "deep", 9) for n in range(9) for page in ("a", "b")] + [("https://read.xyz/", "root", 5), *((f"https://thin{n}.xyz/", "root", 1) for n in range(5))]
    monkeypatch.setattr(additions_v16, "CRAWLED_PAGES", (config.BUNDLED_RANDOM_PAGES_V15,))
    for name, rows in ((config.BUNDLED_IDN_PAGES, foreign), (config.BUNDLED_RANDOM_PAGES_V15, crawled)):
        digests[name] = _gzip_csv(bundled / name, pd.DataFrame(rows, columns=["url", "kind", "domain_pages"]).assign(timestamp="20261105000000", block=1))
    for name, frame in ((config.BUNDLED_RANDOM_PAGES_V16, pd.DataFrame(pages, columns=["url", "kind", "domain_pages"]).assign(timestamp="20261205000000", block=1)),
                        (config.BUNDLED_DISTRUSTED_V16, pd.DataFrame(sites, columns=columns))):
        digests[name] = _gzip_csv(bundled / name, frame)
    monkeypatch.setattr(config, "BUNDLED_FILES_V16", digests)
    monkeypatch.setattr(config, "BUNDLED_FILES_V15", {config.BUNDLED_CERT_POLSKA: _gzip_csv(bundled / config.BUNDLED_CERT_POLSKA, cert)})
    for name, value in (("HOLDOUT_V16_PHISHING", 20), ("HOLDOUT_V16_HOME_PAGES", 20), ("HOLDOUT_V16_OTHER_PAGES", 5), ("LURE_NAMES_V16_PER_KIND", 3), ("ADDITIONS_V16_LISTED_AT_MOST", 25),
                        ("ADDITIONS_V16_SITES_AT_LEAST", 30), ("ADDITIONS_V16_OTHER_ALPHABETS", 3), ("HOLDOUT_V16_SHA256", ""), ("DISTRUSTED_SITES_V16_SHA256", ""), ("LURE_NAMES_V16_SHA256", ""), ("ADDITIONS_V16_SHA256", "")):
        monkeypatch.setattr(config, name, value)
    return {"raw_dir": raw, "processed_dir": processed, "bundled_dir": bundled, "reports_dir": reports, "log": lambda text: None}


def _tables(environment) -> dict[str, pd.DataFrame]:
    holdout_v16.prepare_holdout_v16(**environment)
    return {name: pd.read_csv(environment["processed_dir"] / name) for name in holdout_v16.FILENAMES}


# --------------------------------------------------------------------------------------------------
# F
# --------------------------------------------------------------------------------------------------


def test_the_phishing_of_f_was_listed_in_december_and_no_version_has_scored_it(environment):
    phishing = _tables(environment)[holdout_v16.FILENAME].query("label == 1")
    # 0 to 11 are in tables (E of v1.5 among them), 20 to 24 and 31 on other lists, 60 was listed in October already
    assert len(phishing) == 20 and set(phishing["source"]) == {"cert_polska"} and phishing["domain"].is_unique
    assert set(phishing["domain"]) <= {f"bad{n}.top" for n in range(len(OTHER_TABLES), 60)} - {f"bad{n}.top" for n in (20, 21, 22, 23, 24, 31)}
    assert all(url.count("/") == 3 and url.endswith("/") for url in phishing["url"])


def test_the_ordinary_pages_of_f_are_on_no_list_and_in_no_table(environment):
    legitimate = _tables(environment)[holdout_v16.FILENAME].query("label == 0")
    assert len(legitimate) == 25 and set(legitimate["source"]) == {"commoncrawl"}
    assert not {f"site{n}.org" for n in range(len(OTHER_TABLES))} & set(legitimate["domain"])


def test_a_pool_that_is_too_small_stops_the_build(environment, monkeypatch):
    monkeypatch.setattr(config, "HOLDOUT_V16_PHISHING", 100)
    with pytest.raises(ValueError, match="too small"):
        holdout_v16.prepare_holdout_v16(**environment)
    assert not (environment["processed_dir"] / holdout_v16.FILENAME).exists()


# --------------------------------------------------------------------------------------------------
# N
# --------------------------------------------------------------------------------------------------


def test_n_holds_the_december_address_of_sites_that_are_on_no_list_and_in_no_table(environment):
    table = _tables(environment)[holdout_v16.SITES_FILENAME]
    assert set(table["label"]) == {0} and table["domain"].is_unique and set(table["part"]) == {"development", "frozen"}
    assert not {"known.xyz", "thin.top", "seller1.xyz", "seller2.xyz", "seller3.xyz", "seller4.xyz"} & set(table["domain"])  # a table; two pages; four lists of any date
    assert table["url"].str.startswith("https://www.seller").all()  # as December has it


def test_a_block_of_the_crawl_index_has_one_role_because_its_sites_are_neighbours_in_the_alphabet(environment):
    """Over half of the sites share their first three letters with a neighbour in the same block. A model that is
    trained on one of two neighbours has seen part of the other's name."""
    table = _tables(environment)[holdout_v16.SITES_FILENAME]
    roles = holdout_v16.parts_of_blocks("xyz", range(7, 13))
    assert sorted(roles.values()) == ["development", "frozen", "frozen", "training", "training", "training"]
    assert all(part == roles[block] for part, block in zip(table["part"], table["block"], strict=True)) and table["block"].nunique() == 3


def test_the_sites_of_the_second_collection_are_for_training_only(environment):
    sites = holdout_v16.load_sites(environment["bundled_dir"]).set_index("name")["part"]
    assert all(sites[f"extra{n}.xyz"] == "training" for n in range(20))
    assert sites.index.is_unique and sites["seller5.xyz"] == holdout_v16.parts_of_blocks("xyz", range(7, 13))[7 + 5]  # the first collection decides
    assert not any(name.startswith("extra") for name in _tables(environment)[holdout_v16.SITES_FILENAME]["domain"])


def test_the_role_of_a_block_depends_on_the_ending_and_the_blocks_only():
    assert sorted(holdout_v16.parts_of_blocks("top", [5, 9, 7]).values()) == ["development", "frozen", "training"]
    assert holdout_v16.parts_of_blocks("top", [9, 7, 5, 5]) == holdout_v16.parts_of_blocks("top", [5, 7, 9])
    assert list(holdout_v16.parts_of_blocks("ug", [3]).values()) == ["training"]
    first = [min(roles, key=lambda block: roles[block] != "training") for roles in (holdout_v16.parts_of_blocks(f"e{n}", [1, 2, 3]) for n in range(300))]
    assert all(70 < first.count(block) < 130 for block in (1, 2, 3))  # no place in the alphabet is preferred


# --------------------------------------------------------------------------------------------------
# L
# --------------------------------------------------------------------------------------------------


def test_every_lure_name_stands_alone_once_and_with_real_ordinary_pages_behind_it(environment):
    table = _tables(environment)[holdout_v16.LURES_FILENAME]
    assert set(table["label"]) == {1} and set(table["kind"]) == set(holdout_v16.LURE_KINDS)
    for host, rows in table.groupby("host"):
        assert (rows["behind"] == "nothing").sum() == 1 and (rows["behind"] == "ordinary page").sum() == holdout_v16.PAGES_PER_LURE, host
        assert rows["url"].is_unique and all(parse_url(url).host == host for url in rows["url"])
    pages = holdout.load_bundled(config.BUNDLED_RANDOM_PAGES_V16, environment["bundled_dir"])
    behind = set(pages["url"].str.replace(r"^https?://[^/]+", "", regex=True))
    assert {parse_url(url).path for url in table.loc[table["behind"] == "ordinary page", "url"]} <= behind


def test_a_lure_name_is_made_from_a_known_name_by_one_trick_and_is_nobodys_domain(environment):
    table = _tables(environment)[holdout_v16.LURES_FILENAME].drop_duplicates("host")
    known = {f"famous{chr(97 + n)}brandwood" for n in range(26)}
    for row in table[table["kind"] != "hosted lure"].itertuples():
        assert row.imitates in known and host_registered_domain(row.host).split(".")[0] != row.imitates
    hosted = table[table["kind"] == "hosted lure"]
    assert len(hosted) == 3 and all(any(host.endswith("." + platform) for platform in holdout_v16.LURE_PLATFORMS) for host in hosted["host"])


# --------------------------------------------------------------------------------------------------
# the training additions
# --------------------------------------------------------------------------------------------------


def test_the_additions_need_the_evaluation_sets_first(environment):
    with pytest.raises(FileNotFoundError, match="after the evaluation sets"):
        additions_v16.prepare_additions_v16(**environment)


def _additions(environment) -> pd.DataFrame:
    additions_v16.prepare_additions_v16(**environment)
    return pd.read_csv(environment["processed_dir"] / f"{additions_v16.STEM}.csv")


def test_the_additions_hold_sites_of_the_training_part_only_as_october_had_them(environment):
    tables = _tables(environment)
    table = _additions(environment)
    sites = table[table["source"] == "crawl_endings"]
    assert len(sites) == 30 and set(sites["label"]) == {0}  # what the rule gives this ending
    assert sites["domain"].str.startswith("extra").any()  # of both collections
    parts = holdout_v16.load_sites(environment["bundled_dir"]).set_index("name")["part"]
    assert set(parts[sites["domain"]]) == {"training"} and not sites["url"].str.startswith("https://www.").any()  # the October address
    assert not set(table["domain"]) & (set(tables[holdout_v16.SITES_FILENAME]["domain"]) | set(tables[holdout_v16.FILENAME]["domain"]))


def test_the_new_phishing_domains_are_on_no_other_list_and_belong_to_no_popular_site(environment):
    _tables(environment)
    phishing = _additions(environment).query("label == 1")
    # trap39 is on the list of CERT Polska: whatever that list names, of any month, never becomes training data
    assert len(phishing) == 25 and set(phishing["source"]) == {"phishing_domains"} and set(phishing["domain"]) <= {f"trap{n}.xyz" for n in range(39)}
    assert phishing["domain"].is_unique and all(url == f"https://www.{domain}/" for url, domain in zip(phishing["url"], phishing["domain"], strict=True))


def test_sites_named_in_other_alphabets_come_from_the_training_file_of_november(environment):
    _tables(environment)
    table = _additions(environment)
    sites = table[table["source"] == "crawl_idn"]
    # FOREIGN[6] has four pages only, FOREIGN[7] is on a list, the name under .org needs no help
    assert len(sites) == 3 and set(sites["label"]) == {0} and set(sites["domain"]) <= set(FOREIGN[:6])
    home = sites[sites["domain"].isin(FOREIGN[:5])]
    assert len(home) >= 2 and all(url == f"http://www.{domain}/" for url, domain in zip(home["url"], home["domain"], strict=True))  # the home page when the index has it


@pytest.mark.parametrize("ending, ordinary, phishing, called_for, sites, listed, expected", [
    ("biz", 149, 232, 240.2, 463, 197, (92, 143)),  # as many sites as the ending's share calls for; the ratio of 1.5 stays
    ("site", 5, 363, 45.9, 556, 580, (50, 580)),    # never fewer than 50; everything that is listed
    ("top", 2, 2685, 36.0, 306, 4187, (50, 1000)),  # never more than 1,000 listed domains
    ("tk", 3, 385, 0.7, 20, 2103, (20, 1000)),      # fewer sites than wanted
    ("gq", 0, 467, 0.0, 0, 1002, (0, 0)),           # nothing ordinary to set against them: no listed domain either
    ("cn", 245, 870, 795.3, 343, 2223, (343, 0)),   # left out by decision
])
def test_every_ending_gets_what_the_rule_gives_it(ending, ordinary, phishing, called_for, sites, listed, expected):
    assert additions_v16.amounts(ending, ordinary=ordinary, phishing=phishing, called_for=called_for, sites=sites, listed=listed) == expected


def test_the_share_of_an_ending_is_counted_in_sites_with_enough_pages(environment):
    assert additions_v16.shares_of_endings(environment["bundled_dir"]) == {"org": 0.9, "xyz": 0.1}


def test_the_report_says_what_every_ending_got(environment):
    _tables(environment)
    report = additions_v16.prepare_additions_v16(**environment)
    assert report["by_ending"]["xyz"] == {"ordinary before": 1, "phishing before": 2, "sites": 30, "in other alphabets": 3, "listed": 25}
    assert (report["sites"], report["in_other_alphabets"], report["phishing_domains"], report["rows"]) == (30, 3, 25, 58)


# --------------------------------------------------------------------------------------------------
# frozen
# --------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("missing", [OTHER_TABLES[0], "holdout_v15", "train_additions_v15"])
def test_without_a_table_that_they_have_to_avoid_the_sets_are_not_built(environment, missing):
    (environment["processed_dir"] / f"{missing}.csv").unlink()
    with pytest.raises(FileNotFoundError, match=missing):
        holdout_v16.prepare_holdout_v16(**environment)


def test_the_sets_are_reproducible_and_the_report_says_what_they_are(environment):
    first, again = holdout_v16.prepare_holdout_v16(**environment), holdout_v16.prepare_holdout_v16(**environment)
    assert first == again
    report = json.loads((environment["reports_dir"] / holdout_v16.REPORT).read_text(encoding="utf-8"))
    for name in holdout_v16.FILENAMES:
        assert report["files"][name]["sha256"] == sha256_file(environment["processed_dir"] / name)


@pytest.mark.parametrize("name", ["HOLDOUT_V16_SHA256", "DISTRUSTED_SITES_V16_SHA256", "LURE_NAMES_V16_SHA256"])
def test_a_set_that_differs_from_the_frozen_one_is_refused_and_no_file_changes(environment, monkeypatch, name):
    holdout_v16.prepare_holdout_v16(**environment)
    before = {file: (environment["processed_dir"] / file).read_bytes() for file in holdout_v16.FILENAMES}
    monkeypatch.setattr(config, name, "0" * 64)
    with pytest.raises(data.HashMismatchError, match="frozen"):
        holdout_v16.prepare_holdout_v16(**environment)
    assert before == {file: (environment["processed_dir"] / file).read_bytes() for file in holdout_v16.FILENAMES}


def test_additions_that_differ_from_the_pinned_ones_are_refused(environment, monkeypatch):
    _tables(environment)
    monkeypatch.setattr(config, "ADDITIONS_V16_SHA256", "0" * 64)
    with pytest.raises(data.HashMismatchError, match="pinned"):
        additions_v16.prepare_additions_v16(**environment)
    assert not (environment["processed_dir"] / f"{additions_v16.STEM}.csv").exists()


def test_the_material_is_pinned():
    for name, digest in config.BUNDLED_FILES_V16.items():
        assert len(digest) == 64 and sha256_file(config.BUNDLED_DIR / name) == digest, name
    source = next(source for source in data.SOURCES if source.kind == "phishing_domains")
    assert "12a20bf8dd2b7e78d9d38fc12b3e5c970f79d1a7" in source.url and len(source.sha256) == 64


def test_the_distrusted_endings_are_those_of_the_report():
    report = json.loads((config.REPORTS_DIR / "v16_endings.json").read_text(encoding="utf-8"))
    assert {ending for ending, row in report["endings"].items() if row["1.5"]["high"] >= 0.05} == config.DISTRUSTED_ENDINGS


needs_real_sets = pytest.mark.skipif(not (config.PROCESSED_DIR / "holdout_v16.csv").is_file(), reason="run `phishguard data` first")


@needs_real_sets
def test_the_real_sets_are_the_frozen_ones_and_share_no_domain_with_any_table():
    pins = {holdout_v16.FILENAME: config.HOLDOUT_V16_SHA256, holdout_v16.SITES_FILENAME: config.DISTRUSTED_SITES_V16_SHA256, holdout_v16.LURES_FILENAME: config.LURE_NAMES_V16_SHA256}
    for name, digest in pins.items():
        assert digest and sha256_file(config.PROCESSED_DIR / name) == digest, name
    f = holdout.load_holdout(filename=holdout_v16.FILENAME)
    sites = pd.read_csv(config.PROCESSED_DIR / holdout_v16.SITES_FILENAME)
    assert len(f) == config.HOLDOUT_V16_PHISHING + config.HOLDOUT_V16_HOME_PAGES + config.HOLDOUT_V16_OTHER_PAGES
    for name in (*config.SPLIT_NAMES, *OTHER_TABLES):
        taken = set(data.load_table(name)["domain"])
        assert not taken & set(f["domain"]) and not taken & set(sites["domain"]), name
    assert int(f.groupby("domain")["label"].nunique().max()) == 1 and not set(f["domain"]) & set(sites["domain"])
    # no block of the index gives a training row and a row that judges
    snapshot = holdout_v16.load_sites()
    blocks = {part: set(zip(rows["ending"], rows["block"], strict=True)) for part, rows in snapshot.groupby("part")}
    assert not blocks["training"] & blocks["frozen"] and not blocks["development"] & blocks["frozen"]


@needs_real_sets
@pytest.mark.skipif(not (config.PROCESSED_DIR / f"{additions_v16.STEM}.csv").is_file(),
                    reason="a build does not make the table that was tried and dropped; scripts/compare_additions_v16.py does")
def test_the_rows_that_were_tried_and_dropped_share_no_domain_with_the_sets_either():
    tried = data.load_table(additions_v16.STEM)
    for name in (holdout_v16.FILENAME, holdout_v16.SITES_FILENAME):
        assert not set(tried["domain"]) & set(pd.read_csv(config.PROCESSED_DIR / name)["domain"]), name
    added = tried.query("source == 'crawl_endings'")
    assert set(holdout_v16.load_sites().set_index("name")["part"][added["domain"]]) == {"training"} and len(added)
