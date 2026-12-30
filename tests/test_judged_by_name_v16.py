"""A harmless page behind a lure name does not vouch for it (v1.6, decision D-127).

Whoever makes a phishing page chooses what follows the host. So an address whose host is itself a lure, a look-alike
spelling or a sign-in word on a hosting platform, is never judged milder than the bare host.
"""

from __future__ import annotations

import re

import numpy as np
import pandas as pd
import pytest

from phishguard import config, explain, predict
from phishguard.features import build_feature_frame
from phishguard.model import TrainedModel

LOOKALIKE = "https://wikiped" + chr(0x456) + "a.org"
ORDINARY_PAGE = "/2024/05/12/a-walk-through-the-old-town.html"


class _Calibrator:
    """Stands for the fitted model: 0.9 for a bare host, 0.2 as soon as a path, a query or a port follows."""

    def __init__(self, bare: float = 0.9, deep: float = 0.2) -> None:
        self.bare, self.deep, self.rows = bare, deep, []

    def predict_proba(self, frame: pd.DataFrame) -> np.ndarray:
        self.rows.append(len(frame))
        more = (frame["path_length"].to_numpy() > 1) | (frame["query_length"].to_numpy() > 0) | (frame["has_port"].to_numpy() > 0)
        p = np.where(more, self.deep, self.bare)
        return np.column_stack([1 - p, p])


def _model(**values) -> TrainedModel:
    return TrainedModel(pipeline=None, calibrator=_Calibrator(**values), threshold=0.8, threshold_low=0.4, calibration="sigmoid", version="test")


def _frame(*urls: str) -> pd.DataFrame:
    frame = build_feature_frame(list(urls))
    frame.insert(0, "url", list(urls))
    return frame


@pytest.mark.parametrize("url", [LOOKALIKE + ORDINARY_PAGE, "https://paypa1.com/about", "https://paypa1.com/?q=1",
                                 "https://secure-account-update.blogspot.com" + ORDINARY_PAGE,
                                 "https://paypa1.com:8443/", "https://paypa1.com:443", "https://secure-account-update.blogspot.com:8080/"])  # a port alone is chosen as freely as a page
def test_a_lure_name_is_judged_by_the_name_when_that_is_worse(url):
    assert _model().probabilities(_frame(url)).tolist() == [0.9]


@pytest.mark.parametrize("url", ["https://www.wikipedia.org/wiki/Main_Page", "https://garden-tools.com" + ORDINARY_PAGE,
                                 "https://my-garden-diary.blogspot.com" + ORDINARY_PAGE,  # a platform, but no word of a lure
                                 "https://secure-parking.com" + ORDINARY_PAGE])  # the word, but not on a platform: its owner had to buy the name
def test_any_other_address_is_judged_as_a_whole(url):
    assert _model().probabilities(_frame(url)).tolist() == [0.2]


def test_a_page_that_makes_it_worse_still_counts():
    assert _model(bare=0.5, deep=0.95).probabilities(_frame(LOOKALIKE + "/login")).tolist() == [0.95]


def test_a_table_keeps_its_order_and_is_not_changed():
    frame = _frame("https://example.com/a", LOOKALIKE + "/a", "https://example.com/", "https://paypa1.com/a")
    before = frame.copy(deep=True)
    judged = _model().judge(frame)
    assert judged.probabilities.tolist() == [0.2, 0.9, 0.9, 0.9]
    assert judged.by_name.tolist() == [False, True, False, True]
    assert judged.frame["url"].tolist() == ["https://example.com/a", LOOKALIKE + "/", "https://example.com/", "https://paypa1.com/"]
    assert judged.frame["path_length"].tolist() == [2.0, 0.0, 0.0, 0.0]
    assert judged.as_written.tolist() == [0.2, 0.2, 0.9, 0.2]
    pd.testing.assert_frame_equal(frame, before)
    assert judged.frame.dtypes.equals(frame.dtypes) and judged.frame.index.equals(frame.index)


def test_nothing_is_scored_twice_when_no_name_is_a_lure():
    model = _model()
    model.probabilities(_frame("https://example.com/a", "https://example.org/b"))
    assert model.calibrator.rows == [2]


def test_a_table_without_addresses_is_scored_as_it_is():
    frame = _frame(LOOKALIKE + "/a").drop(columns="url")
    assert _model().probabilities(frame).tolist() == [0.2]


needs_model = pytest.mark.skipif(not (config.MODELS_DIR / "metadata.json").is_file(), reason="run `phishguard train` first")


@needs_model
def test_with_the_released_model_an_ordinary_page_behind_a_look_alike_changes_nothing_for_the_better():
    hosts = [LOOKALIKE, "https://vvikipedia.org", "https://paypa1.com", "https://secure-update-acc.blogspot.cz"]
    bare = predict.predict_many([host + "/" for host in hosts])
    for ending in (ORDINARY_PAGE, "/about", "/wiki/Main_Page", "/?q=1", ":8443/", ":443", ":8080" + ORDINARY_PAGE, "//", "/#top"):
        for host, alone, result in zip(hosts, bare, predict.predict_many([host + ending for host in hosts]), strict=True):
            assert result.probability >= alone.probability - 1e-12, host + ending
            assert result.url == host + ending  # the address is shown as it was typed


@needs_model
def test_the_note_is_there_only_when_the_rule_changed_the_level():
    trained = predict.get_model()[0]
    result = predict.predict("https://paypa1.com" + ORDINARY_PAGE)
    alone = trained.calibrator.predict_proba(_frame("https://paypa1.com" + ORDINARY_PAGE))[0, 1]
    assert trained.risk_level(alone) != "High", "choose another example: this one is High without the rule"
    assert result.risk_level == "High" and result.note == explain.NAME_NOTE
    assert predict.predict("https://paypa1.com/login").note is None
    assert predict.predict("https://www.wikipedia.org/wiki/Main_Page").note is None


@needs_model
def test_the_reasons_speak_of_the_name_and_not_of_the_page():
    reasons = [reason["text"] for reason in predict.predict("https://paypa1.com" + ORDINARY_PAGE).reasons]
    assert any("paypa1" in reason for reason in reasons)
    for reason in reasons:  # the page exists, so nothing may be said about it, not even that there is none
        assert not any(word in reason for word in ("old-town", "walk", "Nothing follows", "path", "query", "characters in")), reason


@needs_model
def test_only_an_address_that_was_judged_by_its_name_loses_the_reasons_about_its_page():
    trained = predict.get_model()[0]
    frame = _frame("https://paypa1.com/", "https://paypa1.com/")
    everything = 100  # every reason, not the top five: which five they are changes with the model
    whole, by_name = explain.reasons(trained, frame, everything, by_name=np.array([False, True]))
    assert any("Nothing follows" in reason["text"] for reason in whole)
    assert not any("Nothing follows" in reason["text"] for reason in by_name)
    assert explain.reasons(trained, frame, everything)[1] == whole  # without the mask nothing changes


def test_the_note_is_shown_on_the_command_line_and_on_the_page(monkeypatch):
    from phishguard import cli
    from phishguard.web import app as web_app

    result = predict.Result(url="https://paypa1.com/about", label="phishing", probability=0.98, risk_level="High", model_version="test", note=explain.NAME_NOTE)
    assert explain.NAME_NOTE in cli.format_result(result)
    monkeypatch.setattr(web_app, "predict", lambda url, **_: result)
    client = web_app.create_app().test_client()
    token = re.search(r'name="csrf_token" value="([^"]+)"', client.get("/").get_data(as_text=True)).group(1)
    assert "Judged by the name of the site alone" in client.post("/", data={"url": "https://paypa1.com/about", "csrf_token": token}).get_data(as_text=True)
