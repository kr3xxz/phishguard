"""Reasons added in v1.1: the popularity of the site, and user-content hosting."""

from __future__ import annotations

import pandas as pd
import pytest

from phishguard import explain, model, predict, reputation
from phishguard.features import POPULARITY_FEATURES, build_feature_frame


def _tiers(fired: str | None = None) -> dict[str, float]:
    return {name: float(name == fired) for name in POPULARITY_FEATURES}


@pytest.mark.parametrize(
    "text, fired, sentence",
    [
        ("github.com/login", "popular_main_1k", "github.com is a widely used site (top 1,000)"),
        ("accounts.google.com/signin", "popular_main_1k", "google.com is a widely used site (top 1,000)"),
        ("login.midsize.co.uk/", "popular_main_10k", "midsize.co.uk is a widely used site (top 10,000)"),
        ("smallbank.com/online/login", "popular_main_100k", "smallbank.com is a widely used site (top 100,000)"),
        ("unknown-shop.example/login", None, "The site is not among the widely used ones"),
    ],
)
def test_popularity_sentence_names_the_registered_domain_and_its_tier(text, fired, sentence):
    assert explain.popularity_sentence(text, _tiers(fired)) == sentence


def test_hosting_sentence_names_the_platform_and_says_when_its_popularity_is_not_counted():
    popular = reputation.PopularDomains(["github.io", "google.com"])
    assert explain.hosting_sentence("random-verify-acc.github.io/paypal/login", 1.0, popular) == (
        "Hosted on a platform where anyone can publish pages (github.io); its popularity is not counted"
    )
    assert explain.hosting_sentence("sites.google.com/view/account-verify-88231/home", 1.0, popular) == (
        "Hosted on a platform where anyone can publish pages (sites.google.com); its popularity is not counted"
    )
    assert explain.hosting_sentence("someone.000webhostapp.com/login.php", 1.0, popular) == (
        "Hosted on a platform where anyone can publish pages (000webhostapp.com)"
    )
    assert explain.hosting_sentence("random-verify-acc.github.io/paypal/login", 1.0, None) == (
        "Hosted on a platform where anyone can publish pages (github.io)"
    )
    assert explain.hosting_sentence("example.com/", 0.0, popular) == "Not hosted on a platform where anyone can publish pages"


@pytest.fixture(scope="module")
def listed(tiny_urls, tmp_path_factory):
    """A tiny model whose list holds 60 of the legitimate tiny domains, so that popularity carries weight."""
    directory = tmp_path_factory.mktemp("explain-listed")
    legitimate = sorted(set(tiny_urls.loc[tiny_urls["label"] == 0, "domain"]))[:60]
    path = directory / "popular_domains_tiny.txt"
    path.write_text("".join(f"{domain}\n" for domain in legitimate), encoding="utf-8", newline="\n")
    popular = reputation.PopularDomains.from_file(path, reputation.sha256_file(path))
    frame = pd.concat([tiny_urls, build_feature_frame(tiny_urls["url"].tolist(), popular)], axis=1)
    held = frame["domain"].isin(frame["domain"].drop_duplicates().sample(frac=0.25, random_state=0))
    trained = model.fit_final(frame[~held].reset_index(drop=True), frame[held].reset_index(drop=True),
                              C=1.0, min_df=1, tld_min_frequency=1, calibration="sigmoid", popular=popular)
    model.save_model(trained, {}, directory)
    return directory, legitimate


def test_a_vouched_url_gets_the_popularity_reason_and_it_lowers_the_risk(listed):
    directory, legitimate = listed
    predict.clear_model_cache()
    result = predict.predict(f"https://www.{legitimate[0]}/login", model_dir=directory)
    popularity = [reason for reason in result.reasons if "is a widely used site" in reason["text"]]
    assert popularity == [
        {"text": f"{legitimate[0]} is a widely used site (top 1,000)", "direction": "decreases", "weight": popularity[0]["weight"]}
    ]
    assert popularity[0]["weight"] < 0
    predict.clear_model_cache()


def test_reasons_still_add_up_and_agree_with_their_arrows_for_a_model_with_a_list(listed):
    directory, legitimate = listed
    trained, _ = model.load_model(directory)
    urls = [f"https://www.{legitimate[1]}/account/login", "http://paypal-login.a1b2c3d4e5.xyz/", "https://unknown-shop.example/login"]
    frame = build_feature_frame(urls, trained.popular)
    for part, decision in zip(explain.contributions(trained, frame), trained.pipeline.decision_function(frame), strict=True):
        assert part.logit == pytest.approx(decision, abs=1e-5)
    for reasons in explain.reasons(trained, frame):
        assert 1 <= len(reasons) <= 5
        for reason in reasons:
            assert reason["direction"] == ("increases" if reason["weight"] > 0 else "decreases")
            assert "{" not in reason["text"]
