"""The fresh hold-out of v1.2: built like the one of v1.1, from domains that nothing else has seen.

The rules of the set itself (mix, caps, one label per domain, reproducibility) are those of
``holdout.build_holdout`` and are tested in ``test_holdout.py``. What is new, and tested here, is
where the material comes from and what it must stay clear of.
"""

from __future__ import annotations

import gzip
import zipfile

import pandas as pd
import pytest

from phishguard import config, data, holdout
from phishguard.features import parse_url, registered_domain
from phishguard.integrity import sha256_file

SPLIT_DOMAINS = {"old.com", "seen.org", "bad-seen.top"}
OLD_HOLDOUT_DOMAINS = {"held-site.org", "held-bad.top"}
OLDER_FILE_DOMAINS = {f"stale{n}.top" for n in range(10)} | {"held-bad.top"}


def _older_phishing_file() -> list[str]:
    return [f"http://stale{n}.top/login.php" for n in range(10)] + ["http://held-bad.top/", "garbage line"]


def _newer_phishing_file() -> list[str]:
    urls = []
    for n in range(30):  # first listed in the newer file: the only rows that may be taken
        urls += [f"http://fresh{n}.top/", f"http://fresh{n}.top/login.php", f"http://fresh{n}.top/verify?id={n}"]
    urls += [f"http://stale{n}.top/another-page" for n in range(10)]  # the older file knows these domains
    urls += ["http://old.com/login", "http://www.seen.org/", "http://held-site.org/x", "http://held-bad.top/y", "not a url"]
    return urls


def _october_pages() -> pd.DataFrame:
    rows = []
    for n in range(40):
        rows.append((f"https://www.site{n}.org/", "root", 10))
        rows.append((f"https://blog.site{n}.org/", "root", 10))
    for n in range(10):
        rows.append((f"https://thin{n}.org/", "root", 2))
    for n in range(20):
        rows.append((f"https://shop{n}.net/item/{n}?colour=red", "deep", 30))
    rows += [
        ("https://fresh0.top/", "root", 50),  # phishing in the newer file
        ("https://stale1.top/", "root", 50),  # phishing in the older file
        ("https://old.com/", "root", 50),  # training data
        ("https://held-site.org/", "root", 50),  # the hold-out of v1.1
        ("https://stale3.top/about", "deep", 50),
    ]
    return pd.DataFrame(rows, columns=["url", "kind", "domain_pages"])


def _news() -> list[str]:
    urls = [f"https://news{n}.com/2026/07/story-{m}" for n in range(20) for m in range(6)]
    return urls + ["https://old.com/2026/story", "https://stale2.top/2026/fake-news", "https://fresh2.top/2026/more-fake-news"]


@pytest.fixture()
def tiny_environment(tmp_path, monkeypatch):
    raw, processed, bundled, reports = (tmp_path / name for name in ("raw", "processed", "bundled", "reports"))
    raw.mkdir()
    bundled.mkdir()
    splits = pd.DataFrame(
        {
            "url": ["http://old.com/", "http://old.com/login", "http://seen.org/", "http://seen.org/a", "http://seen.org/n/1",
                    "http://bad-seen.top/", "http://bad-seen.top/x"],
            "label": [0, 0, 0, 0, 0, 1, 1],
            "source": ["phiusiil", "mendeley", "phiusiil", "mendeley", "gdelt", "phiusiil", "phiusiil"],
            "split": ["train", "train", "validation", "validation", "validation", "validation", "validation"],
        }
    )
    splits["domain"] = splits["url"].map(registered_domain)
    data.save_splits(splits, processed)
    old = pd.DataFrame(
        {"url": ["https://held-site.org/", "http://held-bad.top/"], "label": [0, 1], "source": ["commoncrawl", "phishing_database"]}
    )
    old["domain"] = old["url"].map(registered_domain)
    old.to_csv(processed / holdout.HOLDOUT_FILENAME, index=False, encoding="utf-8", lineterminator="\n")
    # sign-in pages of 32 of the 40 crawled sites are training additions of v1.1; eight sites stay free
    added = pd.DataFrame({"url": [f"https://www.site{n}.org/account/login" for n in range(32)], "label": 0, "source": "signin_crawl"})
    added["domain"] = added["url"].map(registered_domain)
    added.to_csv(processed / "train_additions.csv", index=False, encoding="utf-8", lineterminator="\n")

    by_kind: dict[str, list] = {}
    for source in data.SOURCES:
        by_kind.setdefault(source.kind, []).append(source)
    (raw / by_kind["phishing_links"][0].filename).write_text("\n".join(_older_phishing_file()) + "\n", encoding="utf-8")
    (raw / by_kind["phishing_links_newer"][0].filename).write_text("\n".join(_newer_phishing_file()) + "\n", encoding="utf-8")
    news = _news()
    for number, source in enumerate(by_kind["gdelt_holdout_v12"]):
        lines = ["\t".join(["x"] * (config.GDELT_N_COLUMNS - 1) + [url]) for url in news[number::2]]
        with zipfile.ZipFile(raw / source.filename, "w") as archive:
            archive.writestr("events.CSV", "\n".join(lines) + "\n")
    pages = _october_pages().assign(timestamp="20261010000000", block=1)
    bundle = bundled / config.BUNDLED_RANDOM_PAGES_OCTOBER
    with gzip.open(bundle, "wt", encoding="utf-8", newline="") as handle:
        pages[["url", "kind", "timestamp", "domain_pages", "block"]].to_csv(handle, index=False, lineterminator="\n")
    monkeypatch.setattr(config, "BUNDLED_FILES_V12", {config.BUNDLED_RANDOM_PAGES_OCTOBER: sha256_file(bundle)})
    monkeypatch.setattr(config, "HOLDOUT_V12_ROWS", 40)
    monkeypatch.setattr(config, "HOLDOUT_V12_SHA256", "")
    return {"raw_dir": raw, "processed_dir": processed, "bundled_dir": bundled, "reports_dir": reports, "log": lambda text: None}


def _built(environment) -> pd.DataFrame:
    holdout.prepare_holdout_v12(**environment)
    return holdout.load_holdout(environment["processed_dir"], holdout.HOLDOUT_V12_FILENAME)


def test_phishing_rows_come_only_from_domains_first_listed_in_the_newer_file(tiny_environment):
    frame = _built(tiny_environment)
    phishing = frame[frame["label"] == 1]
    assert len(phishing) == 16
    assert all(domain.startswith("fresh") for domain in phishing["domain"])
    assert not set(phishing["domain"]) & OLDER_FILE_DOMAINS


def test_no_row_sits_on_a_domain_of_the_splits_or_of_the_v11_hold_out(tiny_environment):
    frame = _built(tiny_environment)
    assert not set(frame["domain"]) & (SPLIT_DOMAINS | OLD_HOLDOUT_DOMAINS)


def test_no_row_sits_on_a_domain_of_the_v11_training_additions(tiny_environment):
    # 32 of the 40 crawled sites have a sign-in page among the v1.1 additions. The additions are
    # training data, so the home pages of those sites may not be evaluation data: the eight home
    # pages of the set must be exactly the eight sites that are left.
    frame = _built(tiny_environment)
    homes = frame[(frame["label"] == 0) & frame["domain"].str.startswith("site")]
    assert sorted(homes["domain"]) == sorted(f"site{n}.org" for n in range(32, 40))


def test_without_the_v11_training_additions_the_step_refuses_to_run(tiny_environment):
    (tiny_environment["processed_dir"] / "train_additions.csv").unlink()
    with pytest.raises(FileNotFoundError, match="train_additions"):
        holdout.prepare_holdout_v12(**tiny_environment)
    assert not (tiny_environment["processed_dir"] / holdout.HOLDOUT_V12_FILENAME).exists()


def test_no_legitimate_row_sits_on_a_domain_that_either_phishing_file_lists(tiny_environment):
    frame = _built(tiny_environment)
    legitimate = set(frame.loc[frame["label"] == 0, "domain"])
    assert len(frame[frame["label"] == 0]) == 24
    assert not legitimate & OLDER_FILE_DOMAINS
    assert not any(domain.startswith("fresh") for domain in legitimate)


def test_the_mix_is_copied_from_the_validation_split_and_the_sources_keep_their_names(tiny_environment):
    stats = holdout.prepare_holdout_v12(**tiny_environment)
    frame = holdout.load_holdout(tiny_environment["processed_dir"], holdout.HOLDOUT_V12_FILENAME)
    assert stats["rows"] == len(frame) == 40
    assert stats["mix"] == {"phishing": 0.4, "phishing_bare": 0.5, "legitimate_bare": 1 / 3, "legitimate_deep_news": 0.5}
    deep = frame["url"].map(lambda url: data._is_deep(parse_url(url)))
    assert int(((frame["label"] == 1) & ~deep).sum()) == 8
    # the same source names as in the v1.1 hold-out, so that the slice tables of the two line up
    assert frame.groupby("source").size().to_dict() == {"commoncrawl": 16, "gdelt_2026": 8, "phishing_database": 16}


def test_the_step_is_reproducible_reports_itself_and_leaves_the_v11_hold_out_alone(tiny_environment):
    old_path = tiny_environment["processed_dir"] / holdout.HOLDOUT_FILENAME
    before = old_path.read_bytes()
    first = holdout.prepare_holdout_v12(**tiny_environment)
    again = holdout.prepare_holdout_v12(**tiny_environment)
    path = tiny_environment["processed_dir"] / holdout.HOLDOUT_V12_FILENAME
    assert first["sha256"] == again["sha256"] == sha256_file(path)
    assert (tiny_environment["reports_dir"] / "holdout_v12.json").is_file()
    assert first["excluded_domains_of_the_older_phishing_file"] == len(OLDER_FILE_DOMAINS)
    assert old_path.read_bytes() == before


def test_a_v12_hold_out_that_differs_from_the_frozen_one_stops_the_build(tiny_environment, monkeypatch):
    monkeypatch.setattr(config, "HOLDOUT_V12_SHA256", "0" * 64)
    with pytest.raises(data.HashMismatchError, match="frozen"):
        holdout.prepare_holdout_v12(**tiny_environment)


def test_a_changed_october_bundle_is_refused(tiny_environment):
    bundle = tiny_environment["bundled_dir"] / config.BUNDLED_RANDOM_PAGES_OCTOBER
    bundle.write_bytes(bundle.read_bytes() + b"\x00")
    with pytest.raises(data.HashMismatchError, match="bundled"):
        holdout.prepare_holdout_v12(**tiny_environment)


# --------------------------------------------------------------------------------------------------
# the real set
# --------------------------------------------------------------------------------------------------

needs_real_v12_hold_out = pytest.mark.skipif(
    not (config.PROCESSED_DIR / holdout.HOLDOUT_V12_FILENAME).is_file(), reason="run `phishguard data` first"
)


@needs_real_v12_hold_out
def test_real_v12_hold_out_is_the_frozen_one():
    assert config.HOLDOUT_V12_SHA256, "the hold-out of v1.2 must be frozen before any model change"
    assert sha256_file(config.PROCESSED_DIR / holdout.HOLDOUT_V12_FILENAME) == config.HOLDOUT_V12_SHA256


@needs_real_v12_hold_out
def test_real_v12_hold_out_shares_no_registered_domain_with_anything_the_model_learns_from_or_was_tuned_on():
    frame = holdout.load_holdout(filename=holdout.HOLDOUT_V12_FILENAME)
    domains = set(frame["domain"])
    from phishguard import additions

    for name in ("train", "validation"):
        assert not domains & set(data.load_split(name)["domain"]), name
    assert not domains & set(additions.load_additions()["domain"]), "the training additions of v1.1"
    assert not domains & set(holdout.load_holdout()["domain"]), "the v1.1 hold-out (validation data in v1.2)"
    by_label = frame.groupby("domain")["label"].nunique()
    assert int(by_label.max()) == 1  # a registered domain never carries both labels


@needs_real_v12_hold_out
def test_real_v12_hold_out_has_the_mix_of_the_validation_split():
    frame = holdout.load_holdout(filename=holdout.HOLDOUT_V12_FILENAME)
    wanted = holdout.mix_of(data.load_split("validation"))
    got = holdout.mix_of(frame.assign(source=frame["source"].replace({"gdelt_2026": "gdelt"})))
    assert got.phishing == pytest.approx(wanted.phishing, abs=0.001)
    assert got.phishing_bare == pytest.approx(wanted.phishing_bare, abs=0.001)
    assert got.legitimate_bare == pytest.approx(wanted.legitimate_bare, abs=0.001)
    assert got.legitimate_deep_news == pytest.approx(wanted.legitimate_deep_news, abs=0.005)
