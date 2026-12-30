"""The fresh hold-out of v1.3: the rules of the two earlier ones, on domains that no table has seen.

The rules of the set itself (mix, caps, one label per domain, reproducibility) are those of
``holdout.build_holdout`` and are tested in ``test_holdout.py``. What is new, and tested here, is
where the material comes from and how much it must stay clear of: every existing table (the three
splits, both sets of training additions, both earlier hold-outs), the targeted sets, the challenge
set and the older phishing file.
"""

from __future__ import annotations

import gzip
import zipfile

import pandas as pd
import pytest

from phishguard import config, data, holdout
from phishguard.features import parse_url, registered_domain
from phishguard.integrity import sha256_file

SPLIT_DOMAINS = {"old.com", "seen.org", "bad-seen.top", "tested.org"}
EARLIER_HOLDOUT_DOMAINS = {"held-site.org", "held-bad.top", "held12-site.org", "fresh0.top"}
OLDER_FILE_DOMAINS = {f"stale{n}.top" for n in range(10)} | {"held-bad.top"}
TARGETED_DOMAINS = {"site39.org", "fresh1.top"}


def _older_phishing_file() -> list[str]:
    return [f"http://stale{n}.top/login.php" for n in range(10)] + ["http://held-bad.top/", "garbage line"]


def _newer_phishing_file() -> list[str]:
    urls = []
    for n in range(40):  # first listed in the newer file; fresh0 went to the hold-out of v1.2, fresh1 is in a targeted set
        urls += [f"http://fresh{n}.top/", f"http://fresh{n}.top/login.php", f"http://fresh{n}.top/verify?id={n}"]
    urls += [f"http://stale{n}.top/another-page" for n in range(10)]  # the older file knows these domains
    urls += ["http://old.com/login", "http://www.seen.org/", "http://held-site.org/x", "http://held-bad.top/y", "not a url"]
    return urls


def _september_pages() -> pd.DataFrame:
    rows = []
    for n in range(40):
        rows.append((f"https://www.site{n}.org/", "root", 10))
        rows.append((f"https://blog.site{n}.org/", "root", 10))
    for n in range(10):
        rows.append((f"https://thin{n}.org/", "root", 2))
    for n in range(20):
        rows.append((f"https://shop{n}.net/item/{n}?colour=red", "deep", 30))
    rows += [
        ("https://fresh3.top/", "root", 50),  # phishing in the newer file
        ("https://stale1.top/", "root", 50),  # phishing in the older file
        ("https://old.com/", "root", 50),  # training split
        ("https://tested.org/", "root", 50),  # test split
        ("https://held-site.org/", "root", 50),  # the hold-out of v1.1
        ("https://held12-site.org/", "root", 50),  # the hold-out of v1.2
        ("https://stale3.top/about", "deep", 50),
    ]
    return pd.DataFrame(rows, columns=["url", "kind", "domain_pages"])


def _news() -> list[str]:
    urls = [f"https://news{n}.com/2026/08/story-{m}" for n in range(20) for m in range(6)]
    return urls + ["https://old.com/2026/story", "https://stale2.top/2026/fake-news", "https://fresh2.top/2026/more-fake-news"]


def _save(frame: pd.DataFrame, path) -> None:
    frame = frame.assign(domain=frame["url"].map(registered_domain))
    frame.to_csv(path, index=False, encoding="utf-8", lineterminator="\n")


@pytest.fixture()
def tiny_environment(tmp_path, monkeypatch):
    raw, processed, bundled, reports = (tmp_path / name for name in ("raw", "processed", "bundled", "reports"))
    raw.mkdir()
    bundled.mkdir()
    splits = pd.DataFrame(
        {
            "url": ["http://old.com/", "http://old.com/login", "http://seen.org/", "http://seen.org/a", "http://seen.org/n/1",
                    "http://bad-seen.top/", "http://bad-seen.top/x", "http://tested.org/"],
            "label": [0, 0, 0, 0, 0, 1, 1, 0],
            "source": ["phiusiil", "mendeley", "phiusiil", "mendeley", "gdelt", "phiusiil", "phiusiil", "phiusiil"],
            "split": ["train", "train", "validation", "validation", "validation", "validation", "validation", "test"],
        }
    )
    splits["domain"] = splits["url"].map(registered_domain)
    data.save_splits(splits, processed)
    _save(pd.DataFrame({"url": ["https://held-site.org/", "http://held-bad.top/"], "label": [0, 1],
                        "source": ["commoncrawl", "phishing_database"]}), processed / holdout.HOLDOUT_FILENAME)
    _save(pd.DataFrame({"url": ["https://held12-site.org/", "http://fresh0.top/"], "label": [0, 1],
                        "source": ["commoncrawl", "phishing_database"]}), processed / holdout.HOLDOUT_V12_FILENAME)
    # sign-in pages of sites 0 to 15 are training additions of v1.1, home pages of sites 16 to 30 of v1.2
    _save(pd.DataFrame({"url": [f"https://www.site{n}.org/account/login" for n in range(16)], "label": 0, "source": "signin_crawl"}),
          processed / "train_additions.csv")
    _save(pd.DataFrame({"url": [f"https://www.site{n}.org/" for n in range(16, 31)], "label": 0, "source": "longtail_crawl"}),
          processed / "train_additions_v12.csv")
    # one targeted set names a crawled site and a phishing domain; neither may enter the hold-out
    targeted = tmp_path / "targeted.csv"
    pd.DataFrame({"url": ["https://www.site39.org/login", "http://fresh1.top/"], "label": ["legitimate", "phishing"],
                  "category": "x", "note": "x"}).to_csv(targeted, index=False, encoding="utf-8", lineterminator="\n")
    empty = tmp_path / "empty.csv"
    pd.DataFrame({"url": [], "label": [], "category": [], "note": []}).to_csv(empty, index=False, encoding="utf-8", lineterminator="\n")
    monkeypatch.setattr(config, "TARGETED_SETS", {"one": targeted})
    monkeypatch.setattr(config, "TARGETED_SETS_V12", {"other": empty})
    monkeypatch.setattr(config, "CHALLENGE_PATH", empty)

    by_kind: dict[str, list] = {}
    for source in data.SOURCES:
        by_kind.setdefault(source.kind, []).append(source)
    (raw / by_kind["phishing_links"][0].filename).write_text("\n".join(_older_phishing_file()) + "\n", encoding="utf-8")
    (raw / by_kind["phishing_links_newer"][0].filename).write_text("\n".join(_newer_phishing_file()) + "\n", encoding="utf-8")
    news = _news()
    for number, source in enumerate(by_kind["gdelt_holdout_v13"]):
        lines = ["\t".join(["x"] * (config.GDELT_N_COLUMNS - 1) + [url]) for url in news[number::2]]
        with zipfile.ZipFile(raw / source.filename, "w") as archive:
            archive.writestr("events.CSV", "\n".join(lines) + "\n")
    pages = _september_pages().assign(timestamp="20260910000000", block=1)
    bundle = bundled / config.BUNDLED_RANDOM_PAGES_SEPTEMBER
    with gzip.open(bundle, "wt", encoding="utf-8", newline="") as handle:
        pages[["url", "kind", "timestamp", "domain_pages", "block"]].to_csv(handle, index=False, lineterminator="\n")
    monkeypatch.setattr(config, "BUNDLED_FILES_V13", {config.BUNDLED_RANDOM_PAGES_SEPTEMBER: sha256_file(bundle)})
    monkeypatch.setattr(config, "HOLDOUT_V13_ROWS", 40)
    monkeypatch.setattr(config, "HOLDOUT_V13_SHA256", "")
    return {"raw_dir": raw, "processed_dir": processed, "bundled_dir": bundled, "reports_dir": reports, "log": lambda text: None}


def _built(environment) -> pd.DataFrame:
    holdout.prepare_holdout_v13(**environment)
    return holdout.load_holdout(environment["processed_dir"], holdout.HOLDOUT_V13_FILENAME)


def test_phishing_rows_come_only_from_domains_first_listed_in_the_newer_file_that_nothing_has_used(tiny_environment):
    frame = _built(tiny_environment)
    phishing = frame[frame["label"] == 1]
    assert len(phishing) == 16
    assert all(domain.startswith("fresh") for domain in phishing["domain"])
    assert not set(phishing["domain"]) & OLDER_FILE_DOMAINS
    assert "fresh0.top" not in set(phishing["domain"])  # the hold-out of v1.2 has it
    assert "fresh1.top" not in set(phishing["domain"])  # a targeted set names it


def test_no_row_sits_on_a_domain_of_a_split_the_test_split_included_or_of_an_earlier_hold_out(tiny_environment):
    frame = _built(tiny_environment)
    assert not set(frame["domain"]) & (SPLIT_DOMAINS | EARLIER_HOLDOUT_DOMAINS)


def test_no_row_sits_on_a_domain_of_either_set_of_training_additions_or_of_a_targeted_set(tiny_environment):
    # Sites 0 to 15 are in the additions of v1.1, 16 to 30 in those of v1.2, site 39 in a targeted set.
    # The eight home pages of the set must be exactly the eight sites that are left.
    frame = _built(tiny_environment)
    homes = frame[(frame["label"] == 0) & frame["domain"].str.startswith("site")]
    assert sorted(homes["domain"]) == sorted(f"site{n}.org" for n in range(31, 39))
    assert not set(frame["domain"]) & TARGETED_DOMAINS


@pytest.mark.parametrize("missing", ["train_additions.csv", "train_additions_v12.csv", "holdout.csv", "holdout_v12.csv"])
def test_without_a_table_that_it_has_to_avoid_the_step_refuses_to_run(tiny_environment, missing):
    (tiny_environment["processed_dir"] / missing).unlink()
    with pytest.raises(FileNotFoundError, match=missing.removesuffix(".csv")):
        holdout.prepare_holdout_v13(**tiny_environment)
    assert not (tiny_environment["processed_dir"] / holdout.HOLDOUT_V13_FILENAME).exists()


def test_no_legitimate_row_sits_on_a_domain_that_either_phishing_file_lists(tiny_environment):
    frame = _built(tiny_environment)
    legitimate = set(frame.loc[frame["label"] == 0, "domain"])
    assert len(frame[frame["label"] == 0]) == 24
    assert not legitimate & OLDER_FILE_DOMAINS
    assert not any(domain.startswith("fresh") for domain in legitimate)


def test_the_mix_is_copied_from_the_validation_split_and_the_sources_keep_their_names(tiny_environment):
    stats = holdout.prepare_holdout_v13(**tiny_environment)
    frame = holdout.load_holdout(tiny_environment["processed_dir"], holdout.HOLDOUT_V13_FILENAME)
    assert stats["rows"] == len(frame) == 40
    assert stats["mix"] == {"phishing": 0.4, "phishing_bare": 0.5, "legitimate_bare": 1 / 3, "legitimate_deep_news": 0.5}
    deep = frame["url"].map(lambda url: data._is_deep(parse_url(url)))
    assert int(((frame["label"] == 1) & ~deep).sum()) == 8
    # the same source names as in the earlier hold-outs, so that the slice tables of the three line up
    assert frame.groupby("source").size().to_dict() == {"commoncrawl": 16, "gdelt_2026": 8, "phishing_database": 16}


def test_the_step_is_reproducible_reports_itself_and_leaves_the_earlier_hold_outs_alone(tiny_environment):
    earlier = [tiny_environment["processed_dir"] / name for name in (holdout.HOLDOUT_FILENAME, holdout.HOLDOUT_V12_FILENAME)]
    before = [path.read_bytes() for path in earlier]
    first = holdout.prepare_holdout_v13(**tiny_environment)
    again = holdout.prepare_holdout_v13(**tiny_environment)
    path = tiny_environment["processed_dir"] / holdout.HOLDOUT_V13_FILENAME
    assert first["sha256"] == again["sha256"] == sha256_file(path)
    assert (tiny_environment["reports_dir"] / "holdout_v13.json").is_file()
    assert first["excluded_domains_of_the_older_phishing_file"] == len(OLDER_FILE_DOMAINS)
    assert first["excluded_domains_of_existing_tables_and_sets"] >= len(SPLIT_DOMAINS | EARLIER_HOLDOUT_DOMAINS | TARGETED_DOMAINS)
    assert [path.read_bytes() for path in earlier] == before


def test_a_v13_hold_out_that_differs_from_the_frozen_one_stops_the_build(tiny_environment, monkeypatch):
    monkeypatch.setattr(config, "HOLDOUT_V13_SHA256", "0" * 64)
    with pytest.raises(data.HashMismatchError, match="frozen"):
        holdout.prepare_holdout_v13(**tiny_environment)


def test_a_changed_september_bundle_is_refused(tiny_environment):
    bundle = tiny_environment["bundled_dir"] / config.BUNDLED_RANDOM_PAGES_SEPTEMBER
    bundle.write_bytes(bundle.read_bytes() + b"\x00")
    with pytest.raises(data.HashMismatchError, match="bundled"):
        holdout.prepare_holdout_v13(**tiny_environment)


# --------------------------------------------------------------------------------------------------
# the real set
# --------------------------------------------------------------------------------------------------

needs_real_v13_hold_out = pytest.mark.skipif(
    not (config.PROCESSED_DIR / holdout.HOLDOUT_V13_FILENAME).is_file(), reason="run `phishguard data` first"
)


@needs_real_v13_hold_out
def test_real_v13_hold_out_is_the_frozen_one():
    assert config.HOLDOUT_V13_SHA256, "the hold-out of v1.3 must be frozen before any model change"
    assert sha256_file(config.PROCESSED_DIR / holdout.HOLDOUT_V13_FILENAME) == config.HOLDOUT_V13_SHA256


@needs_real_v13_hold_out
def test_real_v13_hold_out_shares_no_registered_domain_with_any_other_table_or_set():
    from phishguard import additions

    frame = holdout.load_holdout(filename=holdout.HOLDOUT_V13_FILENAME)
    domains = set(frame["domain"])
    for name in config.SPLIT_NAMES:
        assert not domains & set(data.load_split(name)["domain"]), name
    for name in ("train_additions", "train_additions_v12", "holdout", "holdout_v12"):
        assert not domains & set(data.load_table(name)["domain"]), name
    sets = [*config.TARGETED_SETS.values(), *config.TARGETED_SETS_V12.values(), config.CHALLENGE_PATH]
    sets += [path for path in config.TARGETED_SETS_V13.values() if path.is_file()]
    assert not domains & additions._targeted_domains(sets)
    by_label = frame.groupby("domain")["label"].nunique()
    assert int(by_label.max()) == 1  # a registered domain never carries both labels


@needs_real_v13_hold_out
def test_real_v13_hold_out_has_the_mix_of_the_validation_split():
    frame = holdout.load_holdout(filename=holdout.HOLDOUT_V13_FILENAME)
    wanted = holdout.mix_of(data.load_split("validation"))
    got = holdout.mix_of(frame.assign(source=frame["source"].replace({"gdelt_2026": "gdelt"})))
    assert got.phishing == pytest.approx(wanted.phishing, abs=0.001)
    assert got.phishing_bare == pytest.approx(wanted.phishing_bare, abs=0.001)
    assert got.legitimate_bare == pytest.approx(wanted.legitimate_bare, abs=0.001)
    assert got.legitimate_deep_news == pytest.approx(wanted.legitimate_deep_news, abs=0.005)
