"""The fresh hold-out set of v1.1: new domains only, the mix of the validation split, reproducible."""

from __future__ import annotations

import pandas as pd
import pytest

from phishguard import config, data, holdout
from phishguard.features import normalise_url, parse_url

KNOWN = {"old.com", "seen.org"}
MIX = holdout.Mix(phishing=0.4, phishing_bare=0.5, legitimate_bare=0.75, legitimate_deep_news=0.5)


def _phishing_pool() -> list[str]:
    urls = []
    for n in range(30):
        urls += [f"http://evil{n}.top/", f"http://evil{n}.top/login.php", f"http://evil{n}.top/verify?id={n}"]
    urls += [f"http://flood.xyz/page{n}" for n in range(10)]
    urls += ["http://old.com/login", "http://www.seen.org/", "not a url", "http://evil0.top/"]
    return urls


def _crawl_pages() -> pd.DataFrame:
    rows = []
    for n in range(40):
        rows.append((f"https://www.site{n}.org/", "root", 10))
        rows.append((f"https://blog.site{n}.org/", "root", 10))
    for n in range(10):
        rows.append((f"https://thin{n}.org/", "root", 2))
    for n in range(20):
        rows.append((f"https://shop{n}.net/item/{n}?colour=red", "deep", 30))
        rows.append((f"https://shop{n}.net/about", "deep", 30))
    rows += [("https://evil0.top/", "root", 50), ("https://old.com/", "root", 50), ("https://evil1.top/x", "deep", 50)]
    return pd.DataFrame(rows, columns=["url", "kind", "domain_pages"])


def _news_pool() -> list[str]:
    urls = [f"https://news{n}.com/2026/05/story-{m}" for n in range(20) for m in range(6)]
    return urls + ["https://old.com/2026/story", "https://news0.com/", "https://evil2.top/2026/fake-news"]


def _build(n_rows=40, seed=42, **overrides):
    arguments = dict(
        phishing_urls=_phishing_pool(), crawl_pages=_crawl_pages(), news_urls=_news_pool(),
        known_domains=KNOWN, mix=MIX, n_rows=n_rows, seed=seed,
    )
    arguments.update(overrides)
    return holdout.build_holdout(**arguments)


def test_holdout_has_the_requested_size_and_mix():
    frame, stats = _build()
    assert list(frame.columns) == ["url", "label", "source", "domain"]
    deep = frame["url"].map(lambda url: data._is_deep(parse_url(url)))
    phishing = frame["label"] == 1
    assert (int(phishing.sum()), int((phishing & ~deep).sum()), int((phishing & deep).sum())) == (16, 8, 8)
    assert (int((~phishing).sum()), int((~phishing & ~deep).sum())) == (24, 18)
    assert frame.loc[~phishing & deep, "source"].value_counts().to_dict() == {"gdelt_2026": 3, "commoncrawl": 3}
    assert set(frame["source"]) == {"phishing_database", "commoncrawl", "gdelt_2026"}
    assert stats["scale"] == 1.0 and stats["rows"] == 40


def test_holdout_shares_no_registered_domain_with_the_known_data():
    frame, _ = _build()
    assert not set(frame["domain"]) & KNOWN


def test_holdout_keeps_the_classes_on_separate_registered_domains():
    frame, _ = _build(n_rows=80)
    phishing_domains = set(frame.loc[frame["label"] == 1, "domain"])
    legitimate_domains = set(frame.loc[frame["label"] == 0, "domain"])
    assert not phishing_domains & legitimate_domains
    assert not any(domain.startswith("evil") for domain in legitimate_domains)


def test_holdout_caps_urls_per_site():
    frame, _ = _build(n_rows=80)
    phishing = frame[frame["label"] == 1]
    assert phishing["domain"].value_counts().max() <= config.HOLDOUT_PHISHING_PER_SITE
    bare = frame[(frame["label"] == 0) & ~frame["url"].map(lambda url: data._is_deep(parse_url(url)))]
    assert bare["domain"].value_counts().max() == 1


def test_on_a_hosting_platform_every_subdomain_is_a_site_of_its_own():
    # github.io is a private suffix: user1.github.io and user2.github.io belong to different people
    platform = [f"https://user{n}.github.io/page{m}.html" for n in range(12) for m in range(5)]
    frame, _ = _build(n_rows=80, phishing_urls=_phishing_pool() + platform)
    on_platform = frame[(frame["label"] == 1) & (frame["domain"] == "github.io")]
    per_site = on_platform["url"].map(lambda url: parse_url(url).host).value_counts()
    assert len(on_platform) > config.HOLDOUT_PHISHING_PER_SITE  # the platform as a whole is not capped
    assert per_site.max() <= config.HOLDOUT_PHISHING_PER_SITE  # each site on it is


def test_legitimate_home_pages_come_only_from_sites_with_enough_pages():
    frame, _ = _build(n_rows=80)
    assert not any(domain.startswith("thin") for domain in frame["domain"])
    homes = frame[(frame["label"] == 0) & frame["domain"].str.startswith("site")]["url"]
    assert all(url.startswith("https://www.site") for url in homes)  # the main host, not blog.<site>


def test_holdout_has_no_duplicate_after_normalisation():
    frame, _ = _build(n_rows=80)
    keys = frame["url"].map(normalise_url)
    assert not keys.duplicated().any()


def test_holdout_is_reproducible_and_independent_of_input_order():
    first, _ = _build()
    again, _ = _build()
    shuffled, _ = _build(
        phishing_urls=list(reversed(_phishing_pool())),
        crawl_pages=_crawl_pages().iloc[::-1].reset_index(drop=True),
        news_urls=list(reversed(_news_pool())),
    )
    other_seed, _ = _build(seed=7)
    pd.testing.assert_frame_equal(first, again)
    pd.testing.assert_frame_equal(first, shuffled)
    assert first["url"].tolist() != other_seed["url"].tolist()


def test_holdout_shrinks_evenly_when_a_pool_is_too_small():
    frame, stats = _build(n_rows=4000)
    assert stats["scale"] < 1.0 and len(frame) == stats["rows"] < 4000
    assert (frame["label"] == 1).mean() == pytest.approx(MIX.phishing, abs=0.03)
    assert stats["limited_by"] in {"phishing_bare", "phishing_deep", "legitimate_bare", "legitimate_news", "legitimate_mixed"}


def test_mix_is_measured_on_a_reference_split():
    reference = pd.DataFrame(
        {
            "url": ["http://a.com/", "http://b.com/x", "http://c.com/", "http://d.com/", "http://e.com/n/1", "http://f.com/m"],
            "label": [1, 1, 0, 0, 0, 0],
            "source": ["phiusiil", "phiusiil", "phiusiil", "mendeley", "gdelt", "mendeley"],
        }
    )
    mix = holdout.mix_of(reference)
    assert mix == holdout.Mix(phishing=2 / 6, phishing_bare=0.5, legitimate_bare=0.5, legitimate_deep_news=0.5)


# --------------------------------------------------------------------------------------------------
# the real pipeline step on a tiny environment: raw files + bundle + splits -> frozen holdout.csv
# --------------------------------------------------------------------------------------------------
import gzip  # noqa: E402
import zipfile  # noqa: E402

from phishguard.features import registered_domain  # noqa: E402
from phishguard.integrity import sha256_file  # noqa: E402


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
    by_kind = {}
    for source in data.SOURCES:
        by_kind.setdefault(source.kind, []).append(source)
    (raw / by_kind["phishing_links"][0].filename).write_text("\n".join(_phishing_pool()) + "\n", encoding="utf-8")
    news = _news_pool()
    for number, source in enumerate(by_kind["gdelt_holdout"]):
        lines = ["\t".join(["x"] * (config.GDELT_N_COLUMNS - 1) + [url]) for url in news[number::2]]
        with zipfile.ZipFile(raw / source.filename, "w") as archive:
            archive.writestr("events.CSV", "\n".join(lines) + "\n")
    pages = _crawl_pages().assign(timestamp="20261110000000", block=1)
    bundle = bundled / config.BUNDLED_RANDOM_PAGES
    with gzip.open(bundle, "wt", encoding="utf-8", newline="") as handle:
        pages[["url", "kind", "timestamp", "domain_pages", "block"]].to_csv(handle, index=False, lineterminator="\n")
    monkeypatch.setattr(config, "BUNDLED_FILES", {config.BUNDLED_RANDOM_PAGES: sha256_file(bundle)})
    monkeypatch.setattr(config, "HOLDOUT_ROWS", 40)
    monkeypatch.setattr(config, "HOLDOUT_SHA256", "")
    return {"raw_dir": raw, "processed_dir": processed, "bundled_dir": bundled, "reports_dir": reports, "log": lambda text: None}


def test_the_pipeline_step_writes_the_holdout_with_the_mix_of_validation(tiny_environment):
    stats = holdout.prepare_holdout(**tiny_environment)
    frame = holdout.load_holdout(tiny_environment["processed_dir"])
    assert len(frame) == stats["rows"] == 40
    assert stats["mix"] == {"phishing": 0.4, "phishing_bare": 0.5, "legitimate_bare": 1 / 3, "legitimate_deep_news": 0.5}
    assert not set(frame["domain"]) & {"old.com", "seen.org", "bad-seen.top"}
    assert stats["sha256"] == sha256_file(tiny_environment["processed_dir"] / holdout.HOLDOUT_FILENAME)
    assert (tiny_environment["reports_dir"] / "holdout.json").is_file()
    assert holdout.prepare_holdout(**tiny_environment)["sha256"] == stats["sha256"]


def test_a_holdout_that_differs_from_the_frozen_one_stops_the_build(tiny_environment, monkeypatch):
    monkeypatch.setattr(config, "HOLDOUT_SHA256", "0" * 64)
    with pytest.raises(data.HashMismatchError, match="frozen"):
        holdout.prepare_holdout(**tiny_environment)


def test_a_changed_bundle_is_refused(tiny_environment):
    bundle = tiny_environment["bundled_dir"] / config.BUNDLED_RANDOM_PAGES
    bundle.write_bytes(bundle.read_bytes() + b"\x00")
    with pytest.raises(data.HashMismatchError, match="bundled"):
        holdout.prepare_holdout(**tiny_environment)
