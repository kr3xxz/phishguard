"""Tests for the public prediction API: ``predict(url) -> Result``."""

from __future__ import annotations

import json

import pytest

from phishguard import config, model, predict as predict_module
from phishguard.predict import Result, predict, predict_many

PHISHING_LIKE = "http://198.51.100.9/paypal/login.php?id=abc123&e=user1@example.org"
LEGITIMATE_LIKE = "https://www.gardenbooks12.com"


def test_predict_returns_a_complete_result_for_a_phishing_like_url(tiny_model_dir):
    result = predict(PHISHING_LIKE, model_dir=tiny_model_dir)
    assert isinstance(result, Result)
    assert result.url == PHISHING_LIKE
    assert result.label == "phishing"
    assert result.risk_level == "High"
    assert 0.0 <= result.probability <= 1.0
    assert result.model_version == config.MODEL_VERSION
    assert result.error is None
    assert isinstance(result.reasons, list)


def test_predict_calls_a_plain_home_page_legitimate(tiny_model_dir):
    result = predict(LEGITIMATE_LIKE, model_dir=tiny_model_dir)
    assert result.label == "legitimate"
    assert result.risk_level in ("Low", "Medium")
    assert result.probability < predict(PHISHING_LIKE, model_dir=tiny_model_dir).probability


def test_label_and_risk_level_follow_the_thresholds_of_the_model(tiny_model_dir):
    trained, _ = model.load_model(tiny_model_dir)
    for url in (PHISHING_LIKE, LEGITIMATE_LIKE, "https://www.forestmusicnews3.com/2023/04/team-wins-final-match"):
        result = predict(url, model_dir=tiny_model_dir)
        assert result.label == trained.label(result.probability)
        assert result.risk_level == trained.risk_level(result.probability)
        assert (result.label == "phishing") == (result.risk_level == "High")


INVALID_INPUTS = [
    "",
    "   ",
    None,
    12345,
    b"http://example.com",
    "javascript:alert(1)",
    "data:text/html,<script>alert(1)</script>",
    "not a url",
    "hello",
    "http://",
    "http://exa mple.com/",
    "http://example.com/\x00",
    "http://example.com/‮gpj.exe",
    "a" * 10_000,
    "http://example.com/" + "a" * 100_000,
]


@pytest.mark.parametrize("raw", INVALID_INPUTS, ids=[f"invalid{i}" for i in range(len(INVALID_INPUTS))])
def test_invalid_input_gives_a_clear_error_and_never_raises(raw, tiny_model_dir):
    result = predict(raw, model_dir=tiny_model_dir)
    assert result.error and isinstance(result.error, str)
    assert result.label is None and result.probability is None and result.risk_level is None
    assert result.reasons == []
    assert len(result.url) <= config.MAX_URL_LENGTH


VALID_ODD_INPUTS = [
    "example.com",
    "HTTP://EXAMPLE.COM/",
    "https://example.com/" + "\U0001F600" * 20,
    "https://pаypal.com/",
    "http://[2001:db8::1]/x",
    "http://0xC0A80001/",
    "https://example.com/" + "a" * 5_000,
    "https://xn--zzzzzzzzzzzz.com/",
]


@pytest.mark.parametrize("raw", VALID_ODD_INPUTS, ids=[f"odd{i}" for i in range(len(VALID_ODD_INPUTS))])
def test_unusual_but_valid_urls_get_a_prediction(raw, tiny_model_dir):
    result = predict(raw, model_dir=tiny_model_dir)
    assert result.error is None
    assert result.label in ("phishing", "legitimate")
    assert 0.0 <= result.probability <= 1.0


def test_scheme_www_and_trailing_slash_do_not_change_the_probability(tiny_model_dir):
    variants = ["https://www.gardenbooks12.com/", "http://gardenbooks12.com", "gardenbooks12.com", "HTTPS://WWW.GARDENBOOKS12.COM"]
    probabilities = {predict(variant, model_dir=tiny_model_dir).probability for variant in variants}
    assert len(probabilities) == 1


def test_defanged_input_is_analysed_as_the_real_url(tiny_model_dir):
    plain = predict("http://198.51.100.9/paypal/login.php", model_dir=tiny_model_dir)
    defanged = predict("hxxp://198[.]51[.]100[.]9/paypal/login[.]php", model_dir=tiny_model_dir)
    assert defanged.error is None
    assert defanged.probability == plain.probability


def test_predict_many_keeps_the_order_and_marks_bad_rows(tiny_model_dir):
    results = predict_many([PHISHING_LIKE, "", LEGITIMATE_LIKE, None, "javascript:alert(1)"], model_dir=tiny_model_dir)
    assert [result.error is None for result in results] == [True, False, True, False, False]
    assert results[0].label == "phishing" and results[2].label == "legitimate"
    assert results[0].probability == predict(PHISHING_LIKE, model_dir=tiny_model_dir).probability
    assert predict_many([], model_dir=tiny_model_dir) == []


def test_result_converts_to_a_json_ready_dict(tiny_model_dir):
    as_dict = predict(PHISHING_LIKE, model_dir=tiny_model_dir).to_dict()
    assert list(as_dict) == ["url", "label", "probability", "risk_level", "reasons", "model_version", "error", "note"]
    assert json.loads(json.dumps(as_dict)) == as_dict


def test_the_model_is_loaded_once_and_then_cached(tiny_model_dir, monkeypatch):
    predict_module.clear_model_cache()
    calls = []
    real_load = model.load_model

    def counting_load(model_dir=None):
        calls.append(model_dir)
        return real_load(model_dir)

    monkeypatch.setattr(predict_module.model, "load_model", counting_load)
    predict(PHISHING_LIKE, model_dir=tiny_model_dir)
    predict(LEGITIMATE_LIKE, model_dir=tiny_model_dir)
    predict_many([PHISHING_LIKE, LEGITIMATE_LIKE], model_dir=tiny_model_dir)
    assert len(calls) == 1
    predict_module.clear_model_cache()


def test_a_missing_model_raises_model_not_found(tmp_path):
    predict_module.clear_model_cache()
    with pytest.raises(model.ModelNotFoundError):
        predict(PHISHING_LIKE, model_dir=tmp_path)


# --------------------------------------------------------------------------------------------------
# the real trained model (skipped until `phishguard train` has been run)
# --------------------------------------------------------------------------------------------------

needs_real_model = pytest.mark.skipif(
    not (config.MODELS_DIR / config.MODEL_FILENAME).is_file(), reason="run `phishguard train` first"
)


@needs_real_model
def test_real_model_flags_the_ip_and_brand_example_from_the_definition_of_done():
    result = predict("http://192.168.1.10/paypal/login.php")
    assert result.error is None
    assert result.label == "phishing"
    assert result.probability is not None


@needs_real_model
def test_real_model_calls_wikipedia_legitimate():
    result = predict("https://www.wikipedia.org/")
    assert result.error is None
    assert result.label == "legitimate"
