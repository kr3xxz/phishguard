"""A look-alike of a well-known name is never called Low (v1.5, decision D-119)."""

from __future__ import annotations

import re

import numpy as np
import pandas as pd
import pytest

from phishguard import config, explain, predict
from phishguard.model import TrainedModel


def _model() -> TrainedModel:
    return TrainedModel(pipeline=None, calibrator=None, threshold=0.8, threshold_low=0.4, calibration="sigmoid", version="test")


@pytest.mark.parametrize(("probability", "lookalike", "expected"), [(0.1, False, "Low"), (0.1, True, "Medium"), (0.5, True, "Medium"), (0.9, True, "High"), (0.9, False, "High")])
def test_the_lowest_level_of_a_look_alike_is_medium(probability, lookalike, expected):
    assert _model().risk_level(probability, lookalike=lookalike) == expected


def test_levels_of_a_table_are_those_of_the_single_rows():
    frame = pd.DataFrame({"brand_typo": [0.0, 1.0, 1.0, 0.0]})
    probabilities = np.array([0.1, 0.1, 0.9, 0.5])
    assert _model().risk_levels(probabilities, frame).tolist() == ["Low", "Medium", "High", "Medium"]


def test_the_verdict_and_the_probability_are_not_touched():
    assert _model().label(0.1) == "legitimate"  # only the level says "look twice"


needs_model = pytest.mark.skipif(not (config.MODELS_DIR / "metadata.json").is_file(), reason="run `phishguard train` first")


@needs_model
def test_the_two_addresses_that_1_4_called_low_are_not_low_and_a_note_says_why():
    for url in ("https://wikiped" + chr(0x456) + "a.org/", "https://vvikipedia.org/"):
        result = predict.predict(url)
        assert result.risk_level != "Low", url
        below = result.probability < predict.get_model()[0].threshold_low
        assert result.note == (explain.FLOOR_NOTE if below else None)  # said only where the rule changed the level


@needs_model
def test_an_ordinary_address_has_no_note():
    assert predict.predict("https://www.wikipedia.org/").note is None


def test_the_note_is_shown_on_the_command_line_and_on_the_page(monkeypatch):
    from phishguard import cli
    from phishguard.web import app as web_app

    result = predict.Result(url="https://vvikipedia.org/", label="legitimate", probability=0.1, risk_level="Medium", model_version="test", note=explain.FLOOR_NOTE)
    assert explain.FLOOR_NOTE in cli.format_result(result)
    monkeypatch.setattr(web_app, "predict", lambda url, **_: result)
    client = web_app.create_app().test_client()
    token = re.search(r'name="csrf_token" value="([^"]+)"', client.get("/").get_data(as_text=True)).group(1)
    page = client.post("/", data={"url": "https://vvikipedia.org/", "csrf_token": token}).get_data(as_text=True)
    assert "Raised to Medium risk" in page and "Medium risk" in page
