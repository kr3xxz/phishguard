"""Training additions of v1.1: real sign-in-style URLs of well-known sites, selected by rule."""

from __future__ import annotations

import pandas as pd
import pytest

from phishguard import additions
from phishguard.features import normalise_url, parse_url


def _pages(rows) -> pd.DataFrame:
    """rows: (url, style, status, rank)"""
    frame = pd.DataFrame(rows, columns=["url", "style", "status", "rank"])
    frame["domain"] = frame["url"].map(lambda url: additions.host_registered_domain(parse_url(url).host))
    return frame


def _select(pages, curated=None, **overrides):
    arguments = dict(
        curated=curated or {}, ranks={}, excluded_domains=set(), existing_keys=set(),
        max_rank=100_000, per_domain=4, max_rows=1000, max_path_share=1.0, seed=42,
    )
    arguments.update(overrides)
    return additions.select_additions(pages, **arguments)


def test_additions_are_legitimate_rows_with_a_source_and_a_domain():
    frame, stats = _select(_pages([("https://www.alpha.com/login", "signin", 200, 50)]))
    assert frame.to_dict("records") == [
        {"url": "https://www.alpha.com/login", "label": 0, "source": "signin_crawl", "domain": "alpha.com"}
    ]
    assert stats["rows"] == 1 and stats["domains"] == 1


CANDIDATES = [
    ("https://www.alpha.com/login", "signin", 200, 50),
    ("https://www.redirect.com/account", "account", 302, 60),          # not a successful page
    ("https://www.longtail.com/login", "signin", 200, 250_000),        # not well-known enough
    ("https://www.validation-site.com/login", "signin", 200, 70),      # domain used for evaluation
    ("https://someone.weebly.com/login", "signin", 200, 300),          # anyone can publish there
    ("https://sites.google.com/view/x/login", "signin", 200, 1),       # user-content host of a big name
    ("https://www.beta.com/login?token=abcdef123456", "signin", 200, 80),          # personal parameter
    ("https://www.gamma.com/login?next=https%3A%2F%2Fevil.example%2F", "signin", 200, 90),  # leaves the site
    ("https://www.delta.com/login?next=https%3A%2F%2Fshop.delta.com%2F", "signin", 200, 95),
    ("https://www.epsilon.com/" + "a" * 220 + "/login", "signin", 200, 99),        # too long
    ("https://www.known.com/login", "signin", 200, 40),                # already in train
]


def test_candidates_that_break_a_rule_are_left_out_and_counted():
    frame, stats = _select(
        _pages(CANDIDATES),
        excluded_domains={"validation-site.com"},
        existing_keys={normalise_url("https://www.known.com/login")},
    )
    assert sorted(frame["url"]) == [
        "https://www.alpha.com/login",
        "https://www.delta.com/login?next=https%3A%2F%2Fshop.delta.com%2F",
    ]
    assert stats["dropped"] == {
        "not a successful page": 1, "rank beyond the limit": 1, "domain reserved for evaluation or seen as phishing": 1,
        "user-content host": 2, "personal or session parameter": 1, "return address on another site": 1,
        "too long": 1, "already in the training split": 1,
    }


def test_per_domain_picks_take_turns_between_styles_and_skip_near_duplicates():
    pages = _pages(
        [
            ("https://www.alpha.com/login", "signin", 200, 50),
            ("https://www.alpha.com/login/", "signin", 200, 50),
            ("https://www.alpha.com/signin", "signin", 200, 50),
            ("https://www.alpha.com/account/password", "password", 200, 50),
            ("https://www.alpha.com/verify", "verify", 200, 50),
            ("https://www.alpha.com/login?next=%2Fa", "signin", 200, 50),
            ("https://www.alpha.com/users/sign_in_with_a_long_name", "signin", 200, 50),
        ]
    )
    frame, _ = _select(pages, per_domain=4)
    assert sorted(frame["url"]) == [
        "https://www.alpha.com/account/password",
        "https://www.alpha.com/login",
        "https://www.alpha.com/signin",
        "https://www.alpha.com/verify",
    ]
    five, _ = _select(pages, per_domain=5)
    assert "https://www.alpha.com/login?next=%2Fa" in set(five["url"])  # a query form only after the plain ones


def test_no_single_path_dominates_the_additions():
    rows = [(f"https://www.same{n}.com/login", "signin", 200, 100 + n) for n in range(60)]
    rows += [(f"https://www.other{n}.com/page{n}/signin", "signin", 200, 500 + n) for n in range(20)]
    frame, stats = _select(_pages(rows), max_path_share=0.10)
    paths = frame["url"].map(lambda url: parse_url(url).path)
    assert (paths == "/login").mean() <= 0.10 + 1e-9
    assert (paths != "/login").sum() == 20
    assert stats["dropped"]["path above its share"] == 60 - int((paths == "/login").sum())


def test_the_number_of_additions_is_capped_and_the_choice_is_reproducible():
    rows = [(f"https://www.site{n}.com/login{n}", "signin", 200, 100 + n) for n in range(50)]
    first, stats = _select(_pages(rows), max_rows=20)
    again, _ = _select(_pages(list(reversed(rows))), max_rows=20)
    other, _ = _select(_pages(rows), max_rows=20, seed=7)
    assert len(first) == 20 and stats["rows"] == 20 and stats["available_before_the_cap"] == 50
    pd.testing.assert_frame_equal(first, again)
    assert set(first["url"]) != set(other["url"])


def test_curated_urls_are_added_with_their_own_source_and_must_be_deep():
    curated = {"alpha.com": "https://www.alpha.com/settings/security", "beta.com": "https://www.beta.com/",
               "unranked.com": "https://www.unranked.com/account/password"}
    frame, stats = _select(_pages([]), curated=curated, ranks={"alpha.com": 10, "beta.com": 20})
    assert frame.to_dict("records") == [
        {"url": "https://www.alpha.com/settings/security", "label": 0, "source": "signin_curated", "domain": "alpha.com"}
    ]
    assert stats["by_source"] == {"signin_curated": 1}


def test_report_describes_the_mix_of_the_additions():
    pages = _pages(
        [
            ("https://www.alpha.com/login", "signin", 200, 50),
            ("https://login.beta.com/", "signin", 200, 5_000),
            ("https://portal.gamma.com/account/reset?step=1", "password", 200, 50_000),
        ]
    )
    _, stats = _select(pages)
    assert stats["by_style"] == {"signin": 2, "password": 1}
    assert stats["by_host"] == {"main": 1, "sign-in host": 1, "other subdomain": 1}
    assert stats["by_tier"] == {"top 1,000": 1, "top 10,000": 1, "top 100,000": 1}
    assert stats["with_query"] == 1
    assert stats["first_segments"][0] == ("login", 1) or stats["first_segments"][0][1] == 1


# --------------------------------------------------------------------------------------------------
# shortcut check: did the additions teach a new one-line rule?
# --------------------------------------------------------------------------------------------------
from phishguard.features import build_feature_frame  # noqa: E402


def _featured(rows) -> pd.DataFrame:
    """rows: (url, label) -> a small feature table like the training frame"""
    frame = pd.DataFrame(rows, columns=["url", "label"])
    return pd.concat([frame, build_feature_frame(frame["url"].tolist())], axis=1)


# 4,200 rows, so that 60 additions are 1.4% of the data, as in the real training split
MIXED_TRAIN = (
    [(f"http://bad{n}.top/login", 1) for n in range(600)]
    + [(f"http://bad{n}.top/secure/update?id={n}", 1) for n in range(600)]
    + [(f"http://sub.bad{n}.top/verify", 1) for n in range(600)]
    + [(f"https://www.good{n}.com/", 0) for n in range(1200)]
    + [(f"https://www.good{n}.com/news/story-{n}", 0) for n in range(1200)]
)
GOOD_STATS = {
    "rows": 100, "by_style": {"signin": 40, "password": 20, "account": 30, "verify": 10},
    "by_host": {"main": 40, "sign-in host": 20, "other subdomain": 40}, "with_query": 25,
    "first_segments": [("login", 20), ("account", 15)],
}


def test_shortcut_check_passes_for_varied_additions():
    added = _featured(
        [(f"https://www.shop{n}.com/login", 0) for n in range(20)]
        + [(f"https://www.shop{n}.com/account/verify?step={n}", 0) for n in range(20)]
        + [(f"https://login.shop{n}.com/secure", 0) for n in range(20)]
    )
    report = additions.shortcut_check(_featured(MIXED_TRAIN), added, GOOD_STATS)
    assert report["passed"] is True
    assert {part: report[part]["passed"] for part in ("old_rules", "format_mix", "sign_in_subset")} == {
        "old_rules": True, "format_mix": True, "sign_in_subset": True,
    }
    assert len(report["old_rules"]["rules"]) == 7


def test_shortcut_check_fails_when_the_additions_are_all_one_format():
    stats = {**GOOD_STATS, "first_segments": [("login", 95)], "by_style": {"signin": 100}, "with_query": 0,
             "by_host": {"main": 100}}
    report = additions.shortcut_check(_featured(MIXED_TRAIN), _featured([("https://www.shop1.com/login", 0)]), stats)
    assert report["format_mix"]["passed"] is False and report["passed"] is False
    assert set(report["format_mix"]["failed"]) == {"first path segment", "styles", "query share", "host types"}


def test_shortcut_check_fails_when_one_format_separates_the_sign_in_urls():
    # every legitimate sign-in URL carries a return parameter, no phishing one does
    added = _featured([(f"https://www.shop{n}.com/login?ReturnUrl=%2Fhome{n}", 0) for n in range(60)])
    report = additions.shortcut_check(_featured(MIXED_TRAIN), added, GOOD_STATS)
    worst = max(report["sign_in_subset"]["rules"], key=lambda rule: rule["balanced_accuracy"])
    assert worst["name"] == "has a return or redirect parameter" and worst["balanced_accuracy"] > 0.90
    assert report["sign_in_subset"]["passed"] is False and report["passed"] is False


def test_a_rule_that_never_fires_scores_like_a_coin_in_the_sign_in_subset():
    # 1,800 phishing against 60 legitimate sign-in URLs: plain accuracy would reward "always phishing"
    added = _featured([(f"https://www.shop{n}.com/login", 0) for n in range(60)])
    report = additions.shortcut_check(_featured(MIXED_TRAIN), added, GOOD_STATS)
    by_name = {rule["name"]: rule for rule in report["sign_in_subset"]["rules"]}
    assert by_name["has a return or redirect parameter"]["balanced_accuracy"] == 0.5
    assert report["sign_in_subset"]["phishing"] == 1800 and report["sign_in_subset"]["legitimate"] == 60


# --------------------------------------------------------------------------------------------------
# the real additions (after `phishguard data`)
# --------------------------------------------------------------------------------------------------
import json  # noqa: E402

from phishguard import config, data, holdout, hosting  # noqa: E402
from phishguard.features import host_registered_domain, validate_url  # noqa: E402

needs_real_additions = pytest.mark.skipif(
    not (config.PROCESSED_DIR / additions.ADDITIONS_FILENAME).is_file(), reason="run `phishguard data` first"
)


def _fixture_domains(path) -> set[str]:
    urls = pd.read_csv(path, dtype=str, keep_default_na=False, encoding="utf-8")["url"]
    return {host_registered_domain(parse_url(validate_url(url).url).host) for url in urls}


@needs_real_additions
def test_real_additions_share_no_registered_domain_with_any_evaluation_set():
    domains = set(additions.load_additions()["domain"])
    for name in ("validation", "test"):
        assert not domains & set(data.load_split(name)["domain"]), name
    assert not domains & set(holdout.load_holdout()["domain"]), "hold-out"
    assert not domains & _fixture_domains(config.TARGETED_SETS["legit_signin"]), "legitimate sign-in set"
    assert not domains & _fixture_domains(config.CHALLENGE_PATH), "challenge set"


@needs_real_additions
def test_real_additions_avoid_every_domain_with_a_phishing_record_in_train():
    train = data.load_split("train")
    assert not set(additions.load_additions()["domain"]) & set(train.loc[train["label"] == 1, "domain"])


@needs_real_additions
def test_real_additions_are_legitimate_well_known_capped_and_off_user_content_hosts():
    frame = additions.load_additions()
    tranco = next(source for source in data.SOURCES if source.kind == "tranco")
    ranks = data.load_tranco(config.RAW_DIR / tranco.filename)
    assert set(frame["label"]) == {0} and set(frame["source"]) == {"signin_crawl", "signin_curated"}
    assert frame["domain"].map(ranks).max() <= config.ADDITIONS_MAX_RANK
    assert frame["domain"].value_counts().max() <= config.ADDITIONS_PER_DOMAIN
    assert not any(hosting.is_user_content(parse_url(url).host) for url in frame["url"])
    assert not frame["url"].map(normalise_url).duplicated().any()
    assert not set(frame["url"].map(normalise_url)) & set(data.load_split("train")["url"].map(normalise_url))


@needs_real_additions
def test_real_additions_passed_the_shortcut_check_and_left_the_v10_splits_untouched():
    report = json.loads((config.REPORTS_DIR / "train_additions.json").read_text(encoding="utf-8"))
    assert report["shortcut_check"]["passed"] is True
    assert report["sha256"] == data.sha256_file(config.PROCESSED_DIR / additions.ADDITIONS_FILENAME)
    assert report["rows"] == len(additions.load_additions()) <= report["rules"]["max_rows"]
    for name, digest in config.V10_SPLIT_SHA256.items():
        assert data.sha256_file(config.PROCESSED_DIR / f"{name}.csv") == digest, name
