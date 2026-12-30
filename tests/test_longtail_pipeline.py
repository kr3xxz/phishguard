"""The long-tail additions of v1.2 as a pipeline step, and their shortcut check."""

from __future__ import annotations

import gzip
import json

import pandas as pd
import pytest

from phishguard import config, data, holdout, longtail
from phishguard.features import build_feature_frame, registered_domain
from phishguard.integrity import sha256_file

# --------------------------------------------------------------------------------------------------
# shortcut check: did the additions teach a one-line rule?
# --------------------------------------------------------------------------------------------------


def _with_features(urls: list[str], labels: list[int]) -> pd.DataFrame:
    frame = pd.DataFrame({"url": urls, "label": pd.Series(labels, dtype="int8")})
    return pd.concat([frame, build_feature_frame(urls)], axis=1)


def _balanced_additions(n: int = 20) -> pd.DataFrame:
    """Additions that look like the tiny training data: both classes, each half bare and half deep."""
    urls, labels = [], []
    for i in range(n):
        urls += [f"https://smallsite{i}.example/", f"https://otherplace{i}.example/about/team"]
        labels += [0, 0]
        urls += [f"http://bad-host{i}.example/", f"http://worse-host{i}.example/login.php?id={i}"]
        labels += [1, 1]
    return _with_features(urls, labels)


def test_additions_that_look_like_the_data_pass_the_shortcut_check(tiny_frame):
    report = longtail.shortcut_check(tiny_frame, _balanced_additions())
    assert report["passed"] is True
    assert report["old_rules"]["passed"] and report["bare_share"]["passed"] and report["writing_tells"]["passed"]
    assert report["bare_share"]["legitimate"] == {"before": 0.5, "after": 0.5}
    assert report["bare_share"]["class_gap"] == {"before": 0.0, "after": 0.0}
    assert {rule["name"] for rule in report["writing_tells"]["rules"]} == {"non-ASCII letters in the host", "an explicit port"}


def test_additions_of_one_depth_fail_because_they_open_a_gap_between_the_classes(tiny_frame):
    deep_only = _with_features([f"https://smallsite{i}.example/about/team" for i in range(20)], [0] * 20)
    report = longtail.shortcut_check(tiny_frame, deep_only)
    # 100 of 200 legitimate training URLs are bare; with 20 deep ones added it is 100 of 220,
    # while the phishing class stays at one half: "deep" now leans towards legitimate by 4.5 points
    assert report["bare_share"]["legitimate"]["after"] == pytest.approx(100 / 220)
    assert report["bare_share"]["class_gap"]["after"] == pytest.approx(100 / 220 - 0.5)
    assert report["bare_share"]["passed"] is False and report["passed"] is False


def test_additions_that_move_both_classes_alike_pass_and_the_move_is_still_reported(tiny_frame):
    # 30 bare URLs more in each class: both classes go from 50% to 56.5% bare. Depth says as little
    # about the class as before, so the check passes; the size of the move stays in the report.
    urls = [f"https://smallsite{i}.example/" for i in range(30)] + [f"http://bad-host{i}.example/" for i in range(30)]
    report = longtail.shortcut_check(tiny_frame, _with_features(urls, [0] * 30 + [1] * 30))
    assert report["bare_share"]["largest_shift"] == pytest.approx(130 / 230 - 0.5)
    assert report["bare_share"]["class_gap"] == {"before": 0.0, "after": 0.0}
    assert report["bare_share"]["passed"] is True


def test_a_gap_between_the_classes_may_close_but_not_grow_by_more_than_a_point(tiny_frame):
    # the tiny data has no gap; 6 deep phishing URLs open one of 1.5 points, 4 open one of 1 point at most
    def gap_after(n_deep_phishing: int) -> dict:
        urls = [f"http://worse-host{i}.example/login.php?id={i}" for i in range(n_deep_phishing)]
        return longtail.shortcut_check(tiny_frame, _with_features(urls, [1] * n_deep_phishing))["bare_share"]

    assert gap_after(6)["class_gap"]["after"] == pytest.approx(0.5 - 100 / 206) and gap_after(6)["passed"] is False
    assert gap_after(4)["class_gap"]["after"] == pytest.approx(0.5 - 100 / 204) and gap_after(4)["passed"] is True


def test_additions_whose_classes_are_written_differently_fail(tiny_frame):
    urls = [f"https://smallsite{i}.example/" for i in range(20)] + [f"http://bad-host{i}.example:8080/" for i in range(20)]
    report = longtail.shortcut_check(tiny_frame, _with_features(urls, [0] * 20 + [1] * 20))
    port = next(rule for rule in report["writing_tells"]["rules"] if rule["name"] == "an explicit port")
    assert port["balanced_accuracy"] == 1.0  # every phishing row has a port, no legitimate one
    assert report["writing_tells"]["passed"] is False and report["passed"] is False


def test_additions_that_strengthen_an_old_one_line_rule_fail(tiny_frame):
    # "exactly https://www.<host>" was the shortcut of v1.0's main dataset; 200 more legitimate URLs
    # of that form lift the accuracy of the rule from 75% to 83%
    same_form = _with_features([f"https://www.smallsite{i}.example" for i in range(200)], [0] * 200)
    report = longtail.shortcut_check(tiny_frame, same_form)
    assert report["old_rules"]["largest_gain"] > 0.01 and report["old_rules"]["passed"] is False


# --------------------------------------------------------------------------------------------------
# the pipeline step on a tiny environment
# --------------------------------------------------------------------------------------------------

SPLIT_DOMAINS = {"old.com", "seen.org", "seen2.org", "seen3.org", "bad-seen.top", "bad2.top", "tested.net"}


def _write_table(path, rows: list[tuple[str, int, str]]) -> None:
    frame = pd.DataFrame(rows, columns=["url", "label", "source"])
    frame["domain"] = frame["url"].map(registered_domain)
    frame.to_csv(path, index=False, encoding="utf-8", lineterminator="\n")


def _bundle(path, rows: list[tuple[str, str, int]]) -> str:
    frame = pd.DataFrame(rows, columns=["url", "kind", "domain_pages"]).assign(timestamp="20261110000000", block=1)
    with gzip.open(path, "wt", encoding="utf-8", newline="") as handle:
        frame[["url", "kind", "timestamp", "domain_pages", "block"]].to_csv(handle, index=False, lineterminator="\n")
    return sha256_file(path)


@pytest.fixture()
def tiny_environment(tmp_path, monkeypatch):
    raw, processed, bundled, reports = (tmp_path / name for name in ("raw", "processed", "bundled", "reports"))
    for folder in (raw, processed, bundled):
        folder.mkdir()
    # validation: three of four legitimate URLs and two of three phishing URLs are bare; three of seven are phishing
    splits = pd.DataFrame(
        {
            "url": ["http://old.com/", "http://old.com/login", "http://seen.org/", "http://seen2.org/", "http://seen3.org/",
                    "http://seen.org/a", "http://bad-seen.top/", "http://bad-seen.top/x", "http://bad2.top/", "http://tested.net/",
                    "http://xn--80aswg.xn--p1ai/x"],
            "label": [0, 0, 0, 0, 0, 0, 1, 1, 1, 0, 1],
            "source": ["phiusiil", "mendeley", "phiusiil", "phiusiil", "phiusiil", "mendeley", "phiusiil", "phiusiil", "phiusiil", "phiusiil", "phiusiil"],
            "split": ["train", "train", "validation", "validation", "validation", "validation", "validation", "validation", "validation",
                      "test", "train"],
        }
    )
    splits["domain"] = splits["url"].map(registered_domain)
    data.save_splits(splits, processed)
    _write_table(processed / "train_additions.csv", [("https://www.signin-site.org/account/login", 0, "signin_crawl")])
    _write_table(processed / holdout.HOLDOUT_FILENAME, [("https://held-site.org/", 0, "commoncrawl"), ("http://held-bad.top/", 1, "phishing_database")])
    _write_table(processed / holdout.HOLDOUT_V12_FILENAME, [("https://fresh-site.org/", 0, "commoncrawl"), ("http://fresh-bad.top/", 1, "phishing_database")])
    targeted = tmp_path / "targeted.csv"
    targeted.write_text("url,label,category,note\nhttps://www.targeted-site.org/,legitimate,x,y\n", encoding="utf-8")
    monkeypatch.setattr(config, "TARGETED_SETS", {"one": targeted})
    monkeypatch.setattr(config, "TARGETED_SETS_V12", {})
    monkeypatch.setattr(config, "CHALLENGE_PATH", targeted)

    by_kind = {source.kind: source for source in data.SOURCES}
    older = [f"http://evil{n}.top/" for n in range(30)] + [f"http://evil{n}.top/login.php" for n in range(30)]
    older += ["http://held-bad.top/", "http://xn--e1afmkfd.xn--p1ai/pay"]  # the second: phishing on an internationalised site
    (raw / by_kind["phishing_links"].filename).write_text("\n".join(older) + "\n", encoding="utf-8")
    (raw / by_kind["phishing_links_newer"].filename).write_text("http://fresh-bad.top/\nhttp://listed-later.org/x\n", encoding="utf-8")

    pages = [(f"https://www.site{n}.org/", "root", 10) for n in range(40)] + [(f"https://shop{n}.net/about", "deep", 30) for n in range(30)]
    pages += [(f"https://{name}.site0.org/", "root", 10) for name in ("blog", "forum", "shop", "wiki")]  # other hosts of one site
    pages += [(f"https://{name}/", "root", 50) for name in
              ("old.com", "seen.org", "tested.net", "www.signin-site.org", "held-site.org", "fresh-site.org", "www.targeted-site.org", "listed-later.org")]
    idn_rows = [(f"https://xn--mller-kva.{ending}/", "root", 6) for ending in ("de", "at", "ch", "se", "dk", "fi", "nl", "no")]
    monkeypatch.setattr(config, "BUNDLED_FILES_V12", {
        config.BUNDLED_RANDOM_PAGES_V12: _bundle(bundled / config.BUNDLED_RANDOM_PAGES_V12, pages),
        config.BUNDLED_IDN_PAGES: _bundle(bundled / config.BUNDLED_IDN_PAGES, idn_rows),
    })
    return {"raw_dir": raw, "processed_dir": processed, "bundled_dir": bundled, "reports_dir": reports, "log": lambda text: None}


def test_the_step_writes_additions_of_both_classes_on_new_domains_only(tiny_environment):
    stats = longtail.prepare_additions_v12(**tiny_environment)
    frame = longtail.load_additions_v12(tiny_environment["processed_dir"])
    assert len(frame) == stats["rows"] and set(frame["label"]) == {0, 1}
    used_elsewhere = SPLIT_DOMAINS | {"signin-site.org", "held-site.org", "held-bad.top", "fresh-site.org", "fresh-bad.top", "targeted-site.org"}
    assert not set(frame["domain"]) & used_elsewhere
    assert "listed-later.org" not in set(frame.loc[frame["label"] == 0, "domain"])  # the newer phishing file lists it
    assert stats["legitimate_home_pages"] == 40  # every free site with enough pages
    # the mix of the validation split: 40 home pages want 13 deep pages (13.3) and 40 phishing URLs (39.75),
    # 27 of them bare (26.7)
    assert stats["sizes"] == {"legitimate_bare": 40, "legitimate_deep": 13, "phishing_bare": 27, "phishing_deep": 13}


def test_the_step_levels_the_internationalised_names_of_the_training_data(tiny_environment):
    # training data: one phishing URL on an internationalised site in the split; the additions bring a second
    stats = longtail.prepare_additions_v12(**tiny_environment)
    frame = longtail.load_additions_v12(tiny_environment["processed_dir"])
    counts = stats["internationalised"]
    assert (counts["phishing_before"], counts["legitimate_before"]) == (1, 0)
    assert counts["added"] == counts["phishing_before"] + counts["phishing_in_the_additions"]
    assert int((frame["source"] == "longtail_idn").sum()) == counts["added"] >= 1


def test_the_step_reports_itself_checks_for_shortcuts_and_is_reproducible(tiny_environment):
    first = longtail.prepare_additions_v12(**tiny_environment)
    path = tiny_environment["processed_dir"] / longtail.ADDITIONS_V12_FILENAME
    assert first["sha256"] == sha256_file(path)
    report = json.loads((tiny_environment["reports_dir"] / "train_additions_v12.json").read_text(encoding="utf-8"))
    assert report["sha256"] == first["sha256"] and set(report["shortcut_check"]) >= {"old_rules", "bare_share", "writing_tells", "passed"}
    assert report["excluded_domains"] >= 10 and report["pool"]["crawl_rows"] == 82
    assert longtail.prepare_additions_v12(**tiny_environment)["sha256"] == first["sha256"]


def test_the_number_of_other_hosts_per_site_comes_from_the_configuration(tiny_environment, monkeypatch):
    assert config.LONGTAIL_SUBDOMAIN_PAGES_PER_SITE == 3  # decision D-073
    stats = longtail.prepare_additions_v12(**tiny_environment)
    assert stats["subdomain_pages"] == {"per_site": 3, "available": 4, "added": 3}  # site0 has four other hosts
    monkeypatch.setattr(config, "LONGTAIL_SUBDOMAIN_PAGES_PER_SITE", 1)
    stats = longtail.prepare_additions_v12(**tiny_environment)
    frame = longtail.load_additions_v12(tiny_environment["processed_dir"])
    assert stats["subdomain_pages"]["added"] == 1 == int((frame["source"] == "longtail_subdomain").sum())


def test_the_floor_on_crawled_pages_comes_from_the_configuration(tiny_environment, monkeypatch):
    monkeypatch.setattr(config, "LONGTAIL_MIN_PAGES", 20)  # the sites have 10 pages each: no home page qualifies
    with pytest.raises(ValueError, match="too small"):
        longtail.prepare_additions_v12(**tiny_environment)


def test_without_the_v12_hold_out_the_step_refuses_to_run(tiny_environment):
    (tiny_environment["processed_dir"] / holdout.HOLDOUT_V12_FILENAME).unlink()
    with pytest.raises(FileNotFoundError, match="holdout_v12"):
        longtail.prepare_additions_v12(**tiny_environment)
    assert not (tiny_environment["processed_dir"] / longtail.ADDITIONS_V12_FILENAME).exists()


def test_a_build_whose_additions_are_not_the_frozen_ones_is_refused(tiny_environment):
    # v1.3: the additions of v1.2 are pinned like the hold-outs. The pin of the project does not apply
    # to a tiny set in a folder of its own; a caller can ask for one.
    built = longtail.prepare_additions_v12(**tiny_environment)
    assert longtail.prepare_additions_v12(**tiny_environment, expected_sha256=built["sha256"])["sha256"] == built["sha256"]
    with pytest.raises(data.HashMismatchError, match="frozen"):
        longtail.prepare_additions_v12(**tiny_environment, expected_sha256="0" * 64)


def test_a_changed_training_bundle_is_refused(tiny_environment):
    bundle = tiny_environment["bundled_dir"] / config.BUNDLED_RANDOM_PAGES_V12
    bundle.write_bytes(bundle.read_bytes() + b"\x00")
    with pytest.raises(data.HashMismatchError, match="bundled"):
        longtail.prepare_additions_v12(**tiny_environment)


# --------------------------------------------------------------------------------------------------
# the additions as training data
# --------------------------------------------------------------------------------------------------


def test_the_training_frame_is_the_split_plus_the_additions_of_both_releases(tmp_path):
    _write_table(tmp_path / "train.csv", [("https://www.example.org/", 0, "phiusiil"), ("http://198.51.100.7/login.php", 1, "phiusiil")])
    _write_table(tmp_path / "train_additions.csv", [("https://www.signin-site.org/account/login", 0, "signin_crawl")])
    assert data.load_training_frame(tmp_path)["source"].tolist() == ["phiusiil", "phiusiil", "signin_crawl"]
    _write_table(tmp_path / longtail.ADDITIONS_V12_FILENAME, [("https://smallsite.example/", 0, "longtail_crawl"), ("http://bad-host.example/", 1, "longtail_phishing")])
    frame = data.load_training_frame(tmp_path)
    assert frame["source"].tolist() == ["phiusiil", "phiusiil", "signin_crawl", "longtail_crawl", "longtail_phishing"]
    assert frame["label"].tolist() == [0, 1, 0, 0, 1] and frame["host_is_ip"].tolist() == [0.0, 1.0, 0.0, 0.0, 0.0]
