"""Tests for the explanations: exact contributions and plain-English reasons."""

from __future__ import annotations

import json
import re

import numpy as np
import pytest

from phishguard import config, explain, model
from phishguard.features import build_feature_frame, normalise_url
from phishguard.predict import predict

IP_URL = "http://198.51.100.9/paypal/login.php?id=abc123&e=user1@example.org"
BRAND_URL = "http://paypal-login.k3j9x0q2ab.xyz/"
LEGITIMATE_URL = "https://www.gardenbooks12.com"
NEWS_URL = "https://www.forestmusicnews3.com/2023/04/team-wins-final-match-after-long-debate"
SAMPLE_URLS = [IP_URL, BRAND_URL, LEGITIMATE_URL, NEWS_URL, "https://example.org/a?b=1", "http://user@evil-host.example.net/x"]


@pytest.fixture(scope="module")
def trained(tiny_model_dir):
    return model.load_model(tiny_model_dir)[0]


def _reasons(trained, url):
    return explain.reasons(trained, build_feature_frame([url]))[0]


# --------------------------------------------------------------------------------------------------
# contributions are exact
# --------------------------------------------------------------------------------------------------


def test_contributions_add_up_to_the_decision_value_of_the_model(trained):
    frame = build_feature_frame(SAMPLE_URLS)
    decision = trained.pipeline.decision_function(frame)
    parts = explain.contributions(trained, frame)
    assert len(parts) == len(SAMPLE_URLS)
    for part, expected in zip(parts, decision, strict=True):
        total = part.intercept + sum(part.numeric.values()) + part.tld_weight + part.ngram_total
        assert total == pytest.approx(expected, abs=1e-5)
        assert part.logit == pytest.approx(expected, abs=1e-5)
        assert set(part.numeric) == set(model.NUMERIC_FEATURES)


def test_character_scores_add_up_to_the_ngram_contribution(trained):
    frame = build_feature_frame(SAMPLE_URLS)
    for url, part in zip(SAMPLE_URLS, explain.contributions(trained, frame), strict=True):
        assert part.text == normalise_url(url).lower()
        assert len(part.characters) == len(part.text)
        assert part.unplaced == pytest.approx(0.0, abs=1e-9)  # every n-gram was found in the text
        assert float(part.characters.sum()) == pytest.approx(part.ngram_total, abs=1e-6)


def test_strongest_segment_finds_the_best_run_of_characters():
    scores = np.array([0.1, -0.5, 0.4, 0.6, -0.1, 0.5, -2.0, 0.3])
    assert explain.strongest_segment(scores) == (2, 6, pytest.approx(1.4))
    assert explain.strongest_segment(-scores) == (6, 7, pytest.approx(2.0))
    assert explain.strongest_segment(np.array([-1.0, -0.2])) is None
    assert explain.strongest_segment(np.array([])) is None


def test_quoted_segment_is_widened_to_whole_words():
    text = "bbc.co.uk/news/technology-12345678"
    start, stop = text.index("bc.co"), text.index("123") + 3
    assert explain.snap_to_words(text, start, stop) == (0, len(text))
    host = "wellsfargo-secure-update-28417.web.app"
    assert explain.snap_to_words(host, host.index("rgo-"), host.index(".web.a") + 6) == (0, len(host))
    # a side is left alone when the word would add more than the limit
    long = "a" * 30 + ".com"
    assert explain.snap_to_words(long, 20, 34, limit=5) == (20, 34)
    assert explain.snap_to_words("abc", 0, 3) == (0, 3)


def test_wording_describes_what_was_measured():
    from phishguard.features import SPEC_BY_NAME

    assert "random" not in SPEC_BY_NAME["path_entropy"].high  # entropy of '/login' is not randomness
    assert "mix of characters" in SPEC_BY_NAME["path_entropy"].high
    for name in ("n_hyphens", "n_underscores", "longest_digit_run", "path_depth"):
        assert "{value} hyphens" not in SPEC_BY_NAME[name].high and "(s)" in SPEC_BY_NAME[name].high


def test_top_level_domain_reason_speaks_of_leaning_not_of_rarity(trained):
    texts = [reason["text"] for url in SAMPLE_URLS for reason in _reasons(trained, url) if "ends in" in reason["text"]]
    assert texts
    assert all("leans towards" in text and "rare" not in text for text in texts)


# --------------------------------------------------------------------------------------------------
# reasons
# --------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("url", SAMPLE_URLS)
def test_reasons_are_well_formed(trained, url):
    reasons = _reasons(trained, url)
    assert 3 <= len(reasons) <= config.MAX_REASONS
    weights = [abs(reason["weight"]) for reason in reasons]
    assert weights == sorted(weights, reverse=True)
    for reason in reasons:
        assert set(reason) == {"text", "direction", "weight"}
        assert reason["direction"] in ("increases", "decreases")
        assert (reason["weight"] > 0) == (reason["direction"] == "increases")
        assert reason["text"] and "{" not in reason["text"] and "}" not in reason["text"]
    assert json.loads(json.dumps(reasons)) == reasons


def test_an_ip_host_url_lists_the_ip_reason(trained):
    reasons = _reasons(trained, IP_URL)
    matching = [reason for reason in reasons if "IP address" in reason["text"]]
    assert matching and matching[0]["direction"] == "increases"


def test_a_brand_lookalike_url_lists_the_brand_reason(trained):
    reasons = _reasons(trained, BRAND_URL)
    matching = [reason for reason in reasons if "brand" in reason["text"]]
    assert matching and matching[0]["direction"] == "increases"


def test_an_at_sign_or_embedded_email_is_named(trained):
    reasons = _reasons(trained, IP_URL)
    assert any("'@'" in reason["text"] or "e-mail" in reason["text"] for reason in reasons)


def test_a_legitimate_looking_url_gets_at_least_one_reason_that_lowers_the_risk(trained):
    assert any(reason["direction"] == "decreases" for reason in _reasons(trained, LEGITIMATE_URL))
    assert any(reason["direction"] == "increases" for reason in _reasons(trained, IP_URL))


@pytest.mark.parametrize("url", SAMPLE_URLS)
def test_quoted_text_really_occurs_in_the_url(trained, url):
    text = normalise_url(url).lower()
    for reason in _reasons(trained, url):
        for quoted in re.findall(r"The text '(.+?)' resembles", reason["text"]):
            assert quoted.removesuffix("...") in text


def test_some_url_gets_a_reason_that_quotes_part_of_the_address(trained):
    quoted = [
        reason
        for url in SAMPLE_URLS
        for reason in _reasons(trained, url)
        if reason["text"].startswith("The text '")
    ]
    assert quoted


def test_reasons_for_several_urls_match_the_reasons_for_each_one(trained):
    together = explain.reasons(trained, build_feature_frame(SAMPLE_URLS))
    assert together == [_reasons(trained, url) for url in SAMPLE_URLS]
    assert _reasons(trained, IP_URL) == _reasons(trained, IP_URL)


def test_red_flags_are_kept_even_when_other_reasons_weigh_more(trained):
    # A user part before '@' almost never occurs in training, so its learned weight is small.
    reasons = _reasons(trained, "http://paypal.com@198.51.100.77/login")
    texts = " | ".join(reason["text"] for reason in reasons)
    assert "IP address" in texts
    assert len(reasons) <= config.MAX_REASONS


# --------------------------------------------------------------------------------------------------
# reasons through the public API
# --------------------------------------------------------------------------------------------------


def test_predict_fills_reasons_for_valid_input_and_leaves_them_empty_for_invalid(tiny_model_dir):
    for url in SAMPLE_URLS:
        result = predict(url, model_dir=tiny_model_dir)
        assert result.error is None and 3 <= len(result.reasons) <= config.MAX_REASONS
    assert predict("javascript:alert(1)", model_dir=tiny_model_dir).reasons == []
    assert predict("", model_dir=tiny_model_dir).reasons == []


needs_real_model = pytest.mark.skipif(
    not (config.MODELS_DIR / config.MODEL_FILENAME).is_file(), reason="run `phishguard train` first"
)

REAL_CASES = [
    ("http://192.168.1.10/paypal/login.php", "IP address"),
    ("https://paypal.com.secure-login.xyz/", "brand"),
    ("http://paypal.com@198.51.100.77/login", "'@'"),
    ("https://bit.ly/3xYzAbC", "link-shortening"),
    ("https://xn--pypal-4ve.com/login", "brand"),
]


@needs_real_model
@pytest.mark.parametrize(("url", "expected_phrase"), REAL_CASES)
def test_real_model_names_the_obvious_red_flag(url, expected_phrase):
    result = predict(url)
    assert result.label == "phishing"
    assert any(expected_phrase in reason["text"] and reason["direction"] == "increases" for reason in result.reasons)


@needs_real_model
def test_real_model_explains_a_legitimate_home_page_with_reasons_that_lower_the_risk():
    result = predict("https://www.wikipedia.org/")
    assert result.label == "legitimate"
    assert sum(reason["direction"] == "decreases" for reason in result.reasons) >= 2
